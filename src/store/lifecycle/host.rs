//! Minimal host integration for the lifecycle sandbox: host tool links,
//! debconf state, and stage-root preparation.

use anyhow::{Context, Result};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use super::types::PackageFormat;

mod tools;
use tools::{host_debconf_available, scan_host_tools, HOST_DEBCONF_CONF};

/// Root of host tools staged into the sandbox.
pub(super) const HOST_TOOLS_ROOT: &str = "/host-tools";
pub(super) const HOST_TOOLS_BIN: &str = "/host-tools/bin";
pub(super) const HOST_TOOLS_SBIN: &str = "/host-tools/sbin";
pub(super) const HOST_TOOLS_SHARE: &str = "/host-tools/share";
pub(super) const HOST_SHARE_FULL: &str = "/host-share";
pub(super) const SHIMS_MOUNT: &str = "/shims";
pub(super) const SCRIPTS_MOUNT: &str = "/scripts";
pub(super) const DEBCONF_MOUNT: &str = "/run/portalis-debconf";

pub(super) struct SandboxHost {
    pub(super) debconf_state: Option<PathBuf>,
    pub(super) host_debconf: bool,
    pub(super) stage_links: Vec<(String, String)>,
    pub(super) extra_dirs: Vec<String>,
}

pub(super) fn prepare(
    format: PackageFormat,
    paths: &crate::paths::Paths,
    shims: &Path,
) -> Result<SandboxHost> {
    let mut stage_links = Vec::new();
    stage_links.extend(scan_host_tools("/usr/bin", HOST_TOOLS_BIN));
    stage_links.extend(scan_host_tools("/usr/sbin", HOST_TOOLS_SBIN));
    stage_links.retain(|(source, _)| !is_account_command_path(source));
    if let Ok(entries) = fs::read_dir("/usr/share") {
        let mut share_links = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if name.is_empty() || name.chars().any(char::is_control) {
                continue;
            }
            if !seen.insert(name.clone()) {
                continue;
            }
            share_links.push((
                format!("usr/share/{name}"),
                format!("{HOST_SHARE_FULL}/{name}"),
            ));
        }
        share_links.sort();
        stage_links.extend(share_links);
    }
    let mut host_debconf = false;
    let mut debconf_state = None;
    let mut extra_dirs = Vec::new();
    if format == PackageFormat::Deb {
        host_debconf = host_debconf_available();
        let debconf = paths.state_dir().join("debconf");
        fs::create_dir_all(&debconf)?;
        fs::set_permissions(&debconf, fs::Permissions::from_mode(0o700))?;
        if host_debconf {
            fs::write(
                shims.join("debconf.conf"),
                HOST_DEBCONF_CONF.replace("/run/portalis-debconf", DEBCONF_MOUNT),
            )?;
            fs::set_permissions(
                shims.join("debconf.conf"),
                fs::Permissions::from_mode(0o644),
            )?;
            stage_links.push((
                "usr/share/debconf".to_string(),
                format!("{HOST_TOOLS_SHARE}/debconf"),
            ));
            if Path::new("/usr/bin/perl").is_file()
                && !stage_links
                    .iter()
                    .any(|(source, _)| source == "usr/bin/perl")
            {
                stage_links.push(("usr/bin/perl".to_string(), format!("{HOST_TOOLS_BIN}/perl")));
            }
            debconf_state = Some(debconf);
        }
        extra_dirs.extend(
            ["etc/alternatives", "var/lib/dpkg/alternatives"]
                .into_iter()
                .map(String::from),
        );
    }
    Ok(SandboxHost {
        debconf_state,
        host_debconf,
        stage_links,
        extra_dirs,
    })
}

fn is_account_command_path(source: &str) -> bool {
    Path::new(source)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| super::shims::ACCOUNT_COMMANDS.contains(&name))
}

/// True for simple package names usable as host resource names: non-empty,
/// ASCII alphanumerics plus `.`, `_`, `+`, `-` only.
fn simple_dependency_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

/// Recursively copies a host directory into the stage root without following
/// symlinks. Existing destinations are skipped; new directories are pushed to
/// `temporary_dirs` (parents before children) and new files to
/// `temporary_files`.
fn copy_host_directory_tree(
    host: &Path,
    stage: &Path,
    temporary_files: &mut Vec<PathBuf>,
    temporary_dirs: &mut Vec<PathBuf>,
) -> Result<()> {
    let host_metadata = fs::symlink_metadata(host)?;
    if !host_metadata.is_dir() || host_metadata.file_type().is_symlink() {
        return Ok(());
    }
    match fs::symlink_metadata(stage) {
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(stage)
                .with_context(|| format!("creating stage directory {}", stage.display()))?;
            fs::set_permissions(
                stage,
                fs::Permissions::from_mode((host_metadata.permissions().mode() & 0o7777) | 0o700),
            )?;
            temporary_dirs.push(stage.to_path_buf());
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", stage.display())),
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(host)? {
        entries.push(entry?);
    }
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let from = entry.path();
        let to = stage.join(entry.file_name());
        let metadata = fs::symlink_metadata(&from)?;
        if metadata.file_type().is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(&from)?, &to)?;
            temporary_files.push(to);
        } else if metadata.is_dir() {
            copy_host_directory_tree(&from, &to, temporary_files, temporary_dirs)?;
        } else if metadata.is_file() {
            fs::copy(&from, &to)?;
            fs::set_permissions(
                &to,
                fs::Permissions::from_mode((metadata.permissions().mode() & 0o7777) | 0o200),
            )?;
            temporary_files.push(to);
        }
    }
    Ok(())
}

/// Projects host resources for dependency packages into the stage root:
/// `/etc/<name>.conf` files and `/var/lib/<name>` directory trees. Missing
/// resources are skipped silently.
pub(super) fn copy_host_dependency_resources(
    stage_root: &Path,
    dependencies: &[String],
    temporary_files: &mut Vec<PathBuf>,
    temporary_dirs: &mut Vec<PathBuf>,
) -> Result<()> {
    for name in dependencies {
        if !simple_dependency_name(name) {
            continue;
        }
        let host_conf = Path::new("/etc").join(format!("{name}.conf"));
        let stage_conf = stage_root.join("etc").join(format!("{name}.conf"));
        if fs::symlink_metadata(&stage_conf).is_err() {
            if let Ok(metadata) = fs::symlink_metadata(&host_conf) {
                if metadata.is_file() && !metadata.file_type().is_symlink() {
                    fs::copy(&host_conf, &stage_conf).with_context(|| {
                        format!("copying {} into the stage root", host_conf.display())
                    })?;
                    fs::set_permissions(&stage_conf, fs::Permissions::from_mode(0o644))?;
                    temporary_files.push(stage_conf);
                }
            }
        }
        let host_lib = Path::new("/var/lib").join(name);
        let stage_lib = stage_root.join("var/lib").join(name);
        if fs::symlink_metadata(&stage_lib).is_err() {
            if let Ok(metadata) = fs::symlink_metadata(&host_lib) {
                if metadata.is_dir() && !metadata.file_type().is_symlink() {
                    copy_host_directory_tree(
                        &host_lib,
                        &stage_lib,
                        temporary_files,
                        temporary_dirs,
                    )?;
                }
            }
        }
    }
    Ok(())
}

/// Replays one account command recorded by the lifecycle shims against the
/// host's trusted account tools. Every failure warns and returns so the
/// installation can continue.
pub(super) fn replay_account_line(line: &str) {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() < 2 || fields[0] != "account" {
        crate::util::warn(format_args!(
            "invalid lifecycle account log line {line:?}; skipping"
        ));
        return;
    }
    let command = fields[1];
    if !super::shims::ACCOUNT_COMMANDS.contains(&command) {
        crate::util::warn(format_args!(
            "unknown lifecycle account command {command:?}; skipping"
        ));
        return;
    }
    if fields
        .iter()
        .any(|field| field.chars().any(char::is_control))
    {
        crate::util::warn(format_args!(
            "lifecycle account log line contains control characters {line:?}; skipping"
        ));
        return;
    }
    let Some(program) = trusted_account_program(command) else {
        crate::util::warn(format_args!(
            "host account command {command} not found; skipping recorded account change"
        ));
        return;
    };
    if !["/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"]
        .iter()
        .any(|prefix| program.starts_with(prefix))
    {
        crate::util::warn(format_args!(
            "host account command {command} must resolve to /usr/bin, /bin, /usr/sbin or /sbin, got {}; skipping",
            program.display()
        ));
        return;
    }
    let status = match std::process::Command::new(&program)
        .args(&fields[2..])
        .status()
    {
        Ok(status) => status,
        Err(error) => {
            crate::util::warn(format_args!(
                "starting {command} for a recorded account change failed: {error}; skipping"
            ));
            return;
        }
    };
    if !status.success() {
        crate::util::warn(format_args!(
            "host account command {command} failed for a recorded account change (status {:?}); continuing",
            status.code()
        ));
    }
}

/// Resolves an account command name to a trusted host program path, allowing
/// symlinks (e.g. addgroup -> adduser) as long as the canonical target is a
/// root-owned, non-group-writable executable under a system bin directory.
/// Returns the original candidate path so argv[0] aliases are preserved.
fn trusted_account_program(name: &str) -> Option<PathBuf> {
    const SEARCH_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
    const ALLOWED_TARGET_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
    for dir in SEARCH_DIRS {
        let candidate = Path::new(dir).join(name);
        if fs::symlink_metadata(&candidate).is_err() {
            continue;
        }
        let target = match fs::canonicalize(&candidate) {
            Ok(target) => target,
            Err(_) => continue,
        };
        if !ALLOWED_TARGET_DIRS
            .iter()
            .any(|allowed| target.starts_with(allowed) && target.parent().is_some())
        {
            continue;
        }
        let metadata = match fs::metadata(&target) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if !metadata.is_file() {
            continue;
        }
        if metadata.uid() != 0 {
            continue;
        }
        let mode = metadata.mode();
        if mode & 0o111 == 0 || mode & 0o022 != 0 {
            continue;
        }
        return Some(candidate);
    }
    None
}
