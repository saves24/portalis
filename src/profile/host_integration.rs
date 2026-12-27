//! Applies current-profile sysusers/tmpfiles integration.
use crate::lsm;
mod rules;
pub(super) use rules::{
    sysusers_config_is_allowed, sysusers_config_rules, tmpfiles_config_dir_rules,
    tmpfiles_config_is_allowed,
};

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::paths::Paths;
use crate::profile::model::{
    generation_dir, manifest_path_in_generation, profile_name, read_current_manifest, read_manifest,
};
use crate::store::layout::list_entries;
use crate::store::plan::{is_host_identity_target, PlanEntryKind};
use crate::util::host_fs::{self, HostConfigValue as EtcValue, HostFileSpec};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfigKind {
    Sysusers,
    Tmpfiles,
    Selinux,
}

impl ConfigKind {
    fn prefix(self) -> &'static str {
        match self {
            ConfigKind::Sysusers => "/usr/lib/sysusers.d/",
            ConfigKind::Tmpfiles => "/usr/lib/tmpfiles.d/",
            ConfigKind::Selinux => "/usr/share/selinux/",
        }
    }

    fn tree_dir(self) -> &'static str {
        match self {
            ConfigKind::Sysusers => "lib/sysusers.d",
            ConfigKind::Tmpfiles => "lib/tmpfiles.d",
            ConfigKind::Selinux => "share/selinux",
        }
    }
}

pub(crate) fn apply(paths: &Paths, links: &super::host_links::HostLinkSnapshot) -> Result<bool> {
    if paths.is_user() || paths.root != Path::new("/") {
        return Ok(false);
    }
    let Some(manifest) = read_current_manifest(paths, &profile_name(paths))? else {
        return Ok(false);
    };
    let previous_selinux_modules = super::host_links::recorded_selinux_modules(paths)?;

    let entries = list_entries(paths)?;
    let mut sysusers = BTreeSet::new();
    let mut tmpfiles = BTreeSet::new();
    let mut selinux = BTreeSet::new();
    for member in &manifest.members {
        if !member.active {
            continue;
        }
        let Some(entry) = entries.iter().find(|entry| entry.id == member.store_id) else {
            continue;
        };
        let Some(capability) = &entry.manifest.runtime_capability else {
            continue;
        };
        sysusers.extend(capability.sysusers.iter().cloned());
        tmpfiles.extend(capability.tmpfiles.iter().cloned());
        selinux.extend(capability.selinux_policy.iter().cloned());
    }

    let mut sysusers_hosts: Vec<PathBuf> = Vec::new();
    for target in &sysusers {
        let Some(host) = owned_config_link(paths, target, ConfigKind::Sysusers) else {
            continue;
        };
        if !host.exists() {
            crate::util::warn(format_args!(
                "sysusers config {} is missing on the host; skipping",
                host.display()
            ));
            continue;
        }
        let text = match std::fs::read_to_string(&host) {
            Ok(text) => text,
            Err(error) => {
                crate::util::warn(format_args!(
                    "sysusers config {} is not valid UTF-8 ({error}); skipping",
                    host.display()
                ));
                continue;
            }
        };
        if let Err(error) = sysusers_config_rules(&text) {
            crate::util::warn(format_args!(
                "sysusers config {} rejected: {error}; skipping",
                host.display()
            ));
            continue;
        }
        sysusers_hosts.push(host);
    }

    let mut selinux_hosts: Vec<PathBuf> = Vec::new();
    let mut desired_selinux_modules: BTreeSet<String> = BTreeSet::new();
    for target in &selinux {
        if !crate::store::detect::is_selinux_policy_module(target) {
            crate::util::warn(format_args!(
                "SELinux policy module {} is not a valid policy module path; skipping",
                target
            ));
            continue;
        }
        let Some(host) = owned_config_link(paths, target, ConfigKind::Selinux) else {
            continue;
        };
        if !host.exists() {
            crate::util::warn(format_args!(
                "SELinux policy module {} is missing on the host; skipping",
                host.display()
            ));
            continue;
        }
        match selinux_module_name(&host) {
            Some(name) => {
                desired_selinux_modules.insert(name);
                selinux_hosts.push(host);
            }
            None => {
                crate::util::warn(format_args!(
                    "SELinux policy module {} has no usable module name; skipping",
                    host.display()
                ));
            }
        }
    }

    let mut required_tmpfiles_dirs: BTreeSet<String> = BTreeSet::new();
    let mut tmpfiles_hosts: Vec<PathBuf> = Vec::new();
    for target in &tmpfiles {
        let Some(host) = owned_config_link(paths, target, ConfigKind::Tmpfiles) else {
            continue;
        };
        if !host.exists() {
            crate::util::warn(format_args!(
                "tmpfiles config {} is missing on the host; skipping",
                host.display()
            ));
            continue;
        }
        let text = match std::fs::read_to_string(&host) {
            Ok(text) => text,
            Err(error) => {
                crate::util::warn(format_args!(
                    "tmpfiles config {} is not valid UTF-8 ({error}); skipping",
                    host.display()
                ));
                continue;
            }
        };
        let dirs = match tmpfiles_config_dir_rules(&text) {
            Ok(dirs) => dirs,
            Err(error) => {
                crate::util::warn(format_args!(
                    "tmpfiles config {} rejected: {error}; skipping",
                    host.display()
                ));
                continue;
            }
        };
        required_tmpfiles_dirs.extend(dirs);
        tmpfiles_hosts.push(host);
    }

    let mut ran = false;
    if !sysusers_hosts.is_empty() {
        match crate::util::trusted_program("systemd-sysusers") {
            Some(tool) => {
                let mut command = std::process::Command::new(tool);
                for host in &sysusers_hosts {
                    command.arg(host);
                }
                ran = true;
                if let Some(status) = run(&mut command) {
                    if !status.success() {
                        crate::util::warn(format_args!("systemd-sysusers exited with {status}"));
                    }
                }
            }
            None => {
                crate::util::warn(format_args!(
                    "systemd-sysusers not found; skipping user registration"
                ));
            }
        }
    }

    if !desired_selinux_modules.is_empty() || !previous_selinux_modules.is_empty() {
        let security = lsm::current();
        let selinux_state = security.selinux;
        let active = matches!(
            selinux_state,
            lsm::SelinuxState::Enforcing | lsm::SelinuxState::Permissive
        );
        if active {
            let tool = match crate::util::trusted_program("semodule") {
                Some(tool) => tool,
                None => bail!("semodule not found; cannot install SELinux policy modules"),
            };
            let policy_type = selinux_policy_type();
            if !desired_selinux_modules.is_empty() {
                let mut command = std::process::Command::new(&tool);
                if let Some(policy_type) = policy_type.as_deref() {
                    command.arg("-s").arg(policy_type);
                }
                command.arg("-X").arg("200").arg("-i");
                for host in &selinux_hosts {
                    command.arg(host);
                }
                ran = true;
                let status = command
                    .status()
                    .map_err(|error| anyhow::anyhow!("failed to run semodule: {error}"))?;
                if !status.success() {
                    bail!(
                        "semodule exited with {status}; SELinux policy modules were not installed"
                    );
                }
            }
            let mut remaining_stale: BTreeSet<String> = BTreeSet::new();
            for name in previous_selinux_modules.difference(&desired_selinux_modules) {
                match remove_selinux_module(&tool, policy_type.as_deref(), name) {
                    Ok(()) => {
                        ran = true;
                    }
                    Err(error) => {
                        crate::util::warn(format_args!(
                            "failed to remove stale SELinux policy module {name}: {error}"
                        ));
                        remaining_stale.insert(name.clone());
                    }
                }
            }
            let recorded: BTreeSet<String> = desired_selinux_modules
                .union(&remaining_stale)
                .cloned()
                .collect();
            if recorded != previous_selinux_modules {
                super::host_links::set_selinux_modules(paths, recorded)?;
            }
        } else if selinux_state != lsm::SelinuxState::Disabled {
            crate::util::warn(format_args!(
                "SELinux state is {}; skipping SELinux policy module installation",
                selinux_state.as_str()
            ));
        }
    }

    if !tmpfiles_hosts.is_empty() {
        match crate::util::trusted_program("systemd-tmpfiles") {
            Some(tool) => {
                let mut command = std::process::Command::new(tool);
                command.arg("--create");
                for host in &tmpfiles_hosts {
                    command.arg(host);
                }
                ran = true;
                if let Some(status) = run(&mut command) {
                    if !status.success() {
                        crate::util::warn(format_args!("systemd-tmpfiles exited with {status}"));
                    }
                }
            }
            None => {
                crate::util::warn(format_args!(
                    "systemd-tmpfiles not found; skipping tmpfiles creation"
                ));
            }
        }
    }

    for dir in &required_tmpfiles_dirs {
        let host = paths.under_path(Path::new(dir));
        match std::fs::symlink_metadata(&host) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
            Ok(_) => {
                if ran {
                    bail!("{dir}: tmpfiles rule did not create required /var directory; sysusers/tmpfiles host side effects may already have taken effect and will not be rolled back");
                }
                bail!("{dir}: tmpfiles rule did not create required /var directory");
            }
            Err(error) => {
                if ran {
                    bail!("{dir}: tmpfiles rule did not create required /var directory ({error}); sysusers/tmpfiles host side effects may already have taken effect and will not be rolled back");
                }
                bail!("{dir}: tmpfiles rule did not create required /var directory ({error})");
            }
        }
    }

    super::host_links::sync_selinux_labels(paths, links)?;

    Ok(ran)
}

/// Returns the module name for a policy module path, stripping known .pp/.cil
/// compression suffixes.
fn selinux_module_name(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    for suffix in [
        ".pp.bz2", ".pp.xz", ".pp.gz", ".pp.zst", ".pp", ".cil.bz2", ".cil.xz", ".cil.gz",
        ".cil.zst", ".cil",
    ] {
        if let Some(stem) = name.strip_suffix(suffix) {
            if stem.is_empty() {
                return None;
            }
            return Some(stem.to_string());
        }
    }
    None
}

/// Removes an installed SELinux policy module with `semodule -X 200 -r`.
fn remove_selinux_module(tool: &Path, policy_type: Option<&str>, name: &str) -> Result<()> {
    let mut command = std::process::Command::new(tool);
    if let Some(policy_type) = policy_type {
        command.arg("-s").arg(policy_type);
    }
    command.arg("-X").arg("200").arg("-r").arg(name);
    let output = command
        .output()
        .map_err(|error| anyhow::anyhow!("failed to run semodule: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "semodule -r {name} exited with {}; stderr: {}",
            output.status,
            stderr.trim()
        );
    }
    Ok(())
}

/// Removes stale SELinux policy modules on the host; best-effort.
pub(crate) fn remove_selinux_modules(paths: &Paths, names: &BTreeSet<String>) -> Result<()> {
    if paths.is_user() || paths.root != Path::new("/") {
        return Ok(());
    }
    if names.is_empty() {
        return Ok(());
    }
    let selinux_state = lsm::current().selinux;
    if !matches!(
        selinux_state,
        lsm::SelinuxState::Enforcing | lsm::SelinuxState::Permissive
    ) {
        return Ok(());
    }
    let Some(tool) = crate::util::trusted_program("semodule") else {
        crate::util::warn(format_args!(
            "semodule not found; skipping SELinux policy module removal"
        ));
        return Ok(());
    };
    let policy_type = selinux_policy_type();
    for name in names {
        if let Err(error) = remove_selinux_module(&tool, policy_type.as_deref(), name) {
            crate::util::warn(format_args!(
                "failed to remove SELinux policy module {name}: {error}"
            ));
        }
    }
    Ok(())
}

/// Removes recorded SELinux policy modules.
pub(crate) fn remove_recorded_selinux_modules(paths: &Paths) -> Result<()> {
    if paths.is_user() || paths.root != Path::new("/") {
        return Ok(());
    }
    let selinux_state = lsm::current().selinux;
    if !matches!(
        selinux_state,
        lsm::SelinuxState::Enforcing | lsm::SelinuxState::Permissive
    ) {
        return Ok(());
    }
    let recorded = super::host_links::recorded_selinux_modules(paths)?;
    if recorded.is_empty() {
        return Ok(());
    }
    remove_selinux_modules(paths, &recorded)?;
    super::host_links::set_selinux_modules(paths, BTreeSet::new())?;
    Ok(())
}

/// Reads the SELINUXTYPE from /etc/selinux/config, if a valid one is present.
fn selinux_policy_type() -> Option<String> {
    let text = std::fs::read_to_string("/etc/selinux/config").ok()?;
    for line in text.lines() {
        let Some(value) = line.trim().strip_prefix("SELINUXTYPE=") else {
            continue;
        };
        let value = value.trim().trim_end_matches('\r');
        if !value.is_empty()
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Some(value.to_string());
        }
    }
    None
}

pub(super) fn tmpfiles_managed_var_dirs(paths: &Paths) -> Result<BTreeSet<String>> {
    let Some(manifest) = read_current_manifest(paths, &profile_name(paths))? else {
        return Ok(BTreeSet::new());
    };
    let entries = list_entries(paths)?;
    let mut tmpfiles = BTreeSet::new();
    for member in &manifest.members {
        if !member.active {
            continue;
        }
        let Some(entry) = entries.iter().find(|entry| entry.id == member.store_id) else {
            continue;
        };
        let Some(capability) = &entry.manifest.runtime_capability else {
            continue;
        };
        tmpfiles.extend(capability.tmpfiles.iter().cloned());
    }

    let mut dirs = BTreeSet::new();
    for target in &tmpfiles {
        let Some(host) = owned_config_link(paths, target, ConfigKind::Tmpfiles) else {
            continue;
        };
        let text = match std::fs::read_to_string(&host) {
            Ok(text) => text,
            Err(error) => {
                crate::util::warn(format_args!(
                    "tmpfiles config {} is not valid UTF-8 ({error}); skipping",
                    host.display()
                ));
                continue;
            }
        };
        let parsed = match tmpfiles_config_dir_rules(&text) {
            Ok(parsed) => parsed,
            Err(error) => {
                crate::util::warn(format_args!(
                    "tmpfiles config {} rejected: {error}; skipping",
                    host.display()
                ));
                continue;
            }
        };
        dirs.extend(parsed);
    }
    Ok(dirs)
}

// Host config must be a symlink to the current generation's sw config file.
fn owned_config_link(paths: &Paths, target: &str, kind: ConfigKind) -> Option<PathBuf> {
    let prefix = Path::new(kind.prefix());
    let Ok(relative) = Path::new(target).strip_prefix(prefix) else {
        crate::util::warn(format_args!(
            "config {} is not under {}; skipping",
            target,
            kind.prefix()
        ));
        return None;
    };
    let components: Vec<Component<'_>> = relative.components().collect();
    if components.is_empty()
        || components
            .iter()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        crate::util::warn(format_args!(
            "config {} has an unusable relative path; skipping",
            target
        ));
        return None;
    }
    if target.chars().any(char::is_control) {
        crate::util::warn(format_args!(
            "config {} contains control characters; skipping",
            target
        ));
        return None;
    }

    let current = match std::fs::canonicalize(super::model::current_path(
        paths,
        &super::model::profile_name(paths),
    )) {
        Ok(current) => current,
        Err(error) => {
            crate::util::warn(format_args!(
                "cannot resolve the current profile generation for {target}: {error}; skipping"
            ));
            return None;
        }
    };
    let expected = current.join("sw").join(kind.tree_dir()).join(relative);

    let host = paths.under_path(Path::new(target));
    let meta = match std::fs::symlink_metadata(&host) {
        Ok(meta) => meta,
        Err(error) => {
            crate::util::warn(format_args!(
                "config {} is unreadable ({error}); skipping",
                host.display()
            ));
            return None;
        }
    };
    if !meta.file_type().is_symlink() {
        crate::util::warn(format_args!(
            "config {} is not a symlink; skipping",
            host.display()
        ));
        return None;
    }
    let link = match std::fs::read_link(&host) {
        Ok(link) => link,
        Err(error) => {
            crate::util::warn(format_args!(
                "cannot read the symlink {}: {error}; skipping",
                host.display()
            ));
            return None;
        }
    };
    if link != expected {
        crate::util::warn(format_args!(
            "config {} points at {} instead of {}; skipping",
            host.display(),
            link.display(),
            expected.display()
        ));
        return None;
    }
    let expected_meta = match std::fs::metadata(&expected) {
        Ok(meta) => meta,
        Err(error) => {
            crate::util::warn(format_args!(
                "the profile-owned target {} is unreadable ({error}); skipping",
                expected.display()
            ));
            return None;
        }
    };
    if !expected_meta.is_file() {
        crate::util::warn(format_args!(
            "the profile-owned target {} is not a regular file; skipping",
            expected.display()
        ));
        return None;
    }
    Some(host)
}

fn run(command: &mut std::process::Command) -> Option<std::process::ExitStatus> {
    match command.status() {
        Ok(status) => Some(status),
        Err(error) => {
            crate::util::warn(format_args!(
                "failed to run {}: {error}",
                command.get_program().display()
            ));
            None
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
enum EtcKind {
    Directory,
    File { sha256: String },
    Symlink { target: String },
}

struct EtcCandidate {
    package: String,
    target: String,
    kind: EtcKind,
    mode: u32,
    uid: u32,
    gid: u32,
    source: PathBuf,
}

fn host_spec(candidate: &EtcCandidate) -> HostFileSpec {
    HostFileSpec {
        mode: candidate.mode,
        uid: candidate.uid,
        gid: candidate.gid,
    }
}

/// Creates a new host file via host_fs.
fn create_host_file(candidate: &EtcCandidate, host: &Path, bytes: &[u8]) -> Result<()> {
    host_fs::create_file(&host_spec(candidate), host, bytes)
}

/// Replaces a host file via host_fs.
fn replace_host_file(
    candidate: &EtcCandidate,
    host: &Path,
    expected_bytes: &[u8],
    expected_meta: &fs::Metadata,
    new_bytes: &[u8],
) -> Result<()> {
    host_fs::replace_file(
        &host_spec(candidate),
        host,
        expected_bytes,
        expected_meta,
        new_bytes,
    )
}

/// Creates a new host symlink via host_fs.
fn create_host_symlink(candidate: &EtcCandidate, host: &Path, target: &str) -> Result<()> {
    host_fs::create_symlink(&host_spec(candidate), host, target)
}

/// Replaces a host symlink via host_fs.
fn replace_host_symlink(
    candidate: &EtcCandidate,
    host: &Path,
    old_target: &str,
    new_target: &str,
) -> Result<()> {
    host_fs::replace_symlink(&host_spec(candidate), host, old_target, new_target)
}

fn etc_new_default_path(host: &Path) -> Option<PathBuf> {
    let name = host.file_name()?.to_str()?;
    Some(host.with_file_name(format!("{name}.portalis-new")))
}

fn write_etc_new_default_file(
    candidate: &EtcCandidate,
    host: &Path,
    bytes: &[u8],
) -> Result<PathBuf> {
    let sidecar = etc_new_default_path(host)
        .ok_or_else(|| anyhow::anyhow!("cannot derive /etc sidecar path for {}", host.display()))?;
    match fs::symlink_metadata(&sidecar) {
        Ok(meta) if meta.file_type().is_file() => {
            let existing =
                fs::read(&sidecar).with_context(|| format!("reading {}", sidecar.display()))?;
            if existing != bytes {
                host_fs::replace_file(&host_spec(candidate), &sidecar, &existing, &meta, bytes)
                    .with_context(|| format!("replacing {}", sidecar.display()))?;
            }
        }
        Ok(_) => bail!(
            "cannot write {}: path exists and is not a regular file",
            sidecar.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            host_fs::create_file(&host_spec(candidate), &sidecar, bytes)
                .with_context(|| format!("creating {}", sidecar.display()))?;
        }
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", sidecar.display()));
        }
    }
    Ok(sidecar)
}

fn write_etc_new_default_symlink(
    candidate: &EtcCandidate,
    host: &Path,
    target: &str,
) -> Result<PathBuf> {
    let sidecar = etc_new_default_path(host)
        .ok_or_else(|| anyhow::anyhow!("cannot derive /etc sidecar path for {}", host.display()))?;
    match fs::symlink_metadata(&sidecar) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let existing = fs::read_link(&sidecar)
                .with_context(|| format!("reading {}", sidecar.display()))?;
            if existing != Path::new(target) {
                bail!(
                    "cannot write {}: existing symlink points elsewhere",
                    sidecar.display()
                );
            }
        }
        Ok(_) => bail!(
            "cannot write {}: path exists and is not a symlink",
            sidecar.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            host_fs::create_symlink(&host_spec(candidate), &sidecar, target)
                .with_context(|| format!("creating {}", sidecar.display()))?;
        }
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", sidecar.display()));
        }
    }
    Ok(sidecar)
}

fn normalize_etc_target(path: &Path) -> Result<PathBuf> {
    let mut out = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => out.push(part),
            Component::ParentDir => {
                if !out.pop() {
                    bail!("path escapes root");
                }
            }
            Component::Prefix(_) => bail!("unsupported path prefix"),
        }
    }
    let text = out.to_string_lossy();
    if !text.starts_with("/etc/") {
        bail!("path is outside /etc");
    }
    Ok(out)
}

fn validate_etc_target(target: &str) -> Result<()> {
    if !target.starts_with("/etc/") || target == "/etc" {
        bail!("target is outside /etc");
    }
    if target.contains('\0') || target.chars().any(char::is_control) {
        bail!("target contains control characters");
    }
    let path = Path::new(target);
    if !path.is_absolute() {
        bail!("target is not absolute");
    }
    if path
        .components()
        .any(|component| !matches!(component, Component::Normal(_) | Component::RootDir))
    {
        bail!("target has invalid components");
    }
    Ok(())
}

fn validate_etc_link_target(paths: &Paths, link_path: &str, target: &str) -> Result<()> {
    if target.is_empty() || target.contains('\0') || target.chars().any(char::is_control) {
        bail!("invalid symlink target");
    }
    let link = Path::new(link_path);
    let parent = link
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing link parent"))?;
    let resolved = if Path::new(target).is_absolute() {
        PathBuf::from(target)
    } else {
        parent.join(target)
    };
    let normalized = normalize_etc_target(&resolved)?;
    let etc_root = paths.under_path(Path::new("/etc"));
    let host_target = paths.under_path(&normalized);
    let etc_canon = fs::canonicalize(&etc_root)?;
    let mut probe = host_target.as_path();
    while fs::symlink_metadata(probe).is_err() {
        let Some(parent) = probe.parent() else {
            bail!("target parent is missing");
        };
        probe = parent;
    }
    let target_exists = fs::symlink_metadata(&host_target).is_ok();
    let probe_canon = fs::canonicalize(probe)?;
    if !probe_canon.starts_with(&etc_canon) || (!target_exists && !probe_canon.is_dir()) {
        bail!("target parent escapes /etc");
    }
    if target_exists {
        let target_canon = fs::canonicalize(&host_target)?;
        if !target_canon.starts_with(&etc_canon) {
            bail!("target escapes /etc");
        }
    }
    Ok(())
}

fn ensure_etc_parent(paths: &Paths, target: &str) -> Result<PathBuf> {
    validate_etc_target(target)?;
    let etc_root = paths.under_path(Path::new("/etc"));
    let meta = fs::symlink_metadata(&etc_root)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("host /etc is not a real directory");
    }
    let host = paths.under_path(Path::new(target));
    let parent = host
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing host parent"))?;
    let mut current = etc_root;
    let rel = parent.strip_prefix(&current)?;
    for component in rel.components() {
        let Component::Normal(part) = component else {
            bail!("invalid parent component");
        };
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            Ok(_) => bail!("{} is not a real directory", current.display()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)?;
                fs::set_permissions(&current, fs::Permissions::from_mode(0o755))?;
                crate::util::sync_dir(&current)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(host)
}

fn apply_etc_dir(candidate: &EtcCandidate, host: &Path) -> Result<()> {
    match fs::symlink_metadata(host) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => Ok(()),
        Ok(_) => bail!("target exists with another type"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(host)?;
            fs::set_permissions(host, fs::Permissions::from_mode(candidate.mode & 0o7777))?;
            // Safety: host is a valid C string; ownership change is best-effort at euid 0.
            if unsafe { libc::geteuid() } == 0 {
                let c_host = CString::new(host.as_os_str().as_bytes())?;
                // Safety: c_host is a valid NUL-terminated path.
                if unsafe { libc::lchown(c_host.as_ptr(), candidate.uid, candidate.gid) } != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
            }
            crate::util::sync_dir(host)?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

fn same_host_file(path: &Path, old_bytes: &[u8]) -> bool {
    fs::read(path).is_ok_and(|bytes| bytes == old_bytes)
}

pub(crate) fn sync_etc(paths: &Paths, old_generation: Option<u64>) -> Result<()> {
    if paths.is_user() {
        return Ok(());
    }
    let etc_root = paths.under_path(Path::new("/etc"));
    match fs::symlink_metadata(&etc_root) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
        _ => return Ok(()),
    }
    let name = profile_name(paths);
    let Some(manifest) = read_current_manifest(paths, &name)? else {
        return Ok(());
    };
    let entries = list_entries(paths)?;

    let old_manifest = old_generation.and_then(|generation| {
        let dir = generation_dir(paths, &name, generation);
        read_manifest(&manifest_path_in_generation(&dir)).ok()
    });

    let mut old_values: BTreeMap<(String, String), EtcValue> = BTreeMap::new();
    if let Some(old_manifest) = old_manifest {
        for member in old_manifest.members.iter().filter(|member| member.active) {
            let Some(store) = entries.iter().find(|entry| entry.id == member.store_id) else {
                continue;
            };
            for entry in store.manifest.package_entries() {
                if !entry.target.starts_with("/etc/") || is_host_identity_target(&entry.target) {
                    continue;
                }
                if validate_etc_target(&entry.target).is_err() {
                    continue;
                }
                let value = match &entry.kind {
                    PlanEntryKind::File { .. } => {
                        let source = store.path.join(entry.target.trim_start_matches('/'));
                        match fs::read(&source) {
                            Ok(bytes) => Some(EtcValue::File(bytes)),
                            Err(_) => None,
                        }
                    }
                    PlanEntryKind::Symlink { target } => Some(EtcValue::Symlink(target.clone())),
                    _ => None,
                };
                if let Some(value) = value {
                    old_values.insert((member.name.clone(), entry.target.clone()), value);
                }
            }
        }
    }

    let mut members: Vec<&crate::profile::model::ProfileMember> = manifest
        .members
        .iter()
        .filter(|member| member.active)
        .collect();
    members.sort_by(|a, b| {
        (a.priority, a.name.as_str(), a.store_id.as_str()).cmp(&(
            b.priority,
            b.name.as_str(),
            b.store_id.as_str(),
        ))
    });

    let mut candidates: BTreeMap<String, EtcCandidate> = BTreeMap::new();
    let mut conflicts = 0usize;
    for member in members {
        let Some(store) = entries.iter().find(|entry| entry.id == member.store_id) else {
            continue;
        };
        for entry in store.manifest.package_entries() {
            if !entry.target.starts_with("/etc/") || is_host_identity_target(&entry.target) {
                continue;
            }
            if validate_etc_target(&entry.target).is_err() {
                continue;
            }
            let kind = match &entry.kind {
                PlanEntryKind::Directory => EtcKind::Directory,
                PlanEntryKind::File { sha256 } => EtcKind::File {
                    sha256: sha256.clone(),
                },
                PlanEntryKind::Symlink { target } => EtcKind::Symlink {
                    target: target.clone(),
                },
            };
            let (uid, gid) = store
                .manifest
                .plan
                .owners
                .get(&entry.target)
                .map(|(uid, gid, _)| (*uid, *gid))
                .unwrap_or((0, 0));
            let candidate = EtcCandidate {
                package: member.name.clone(),
                target: entry.target.clone(),
                kind,
                mode: entry.original_mode.unwrap_or(entry.mode) & 0o7777,
                uid,
                gid,
                source: store.path.join(entry.target.trim_start_matches('/')),
            };
            match candidates.get(&candidate.target) {
                Some(existing)
                    if existing.kind != candidate.kind
                        || existing.mode != candidate.mode
                        || existing.uid != candidate.uid
                        || existing.gid != candidate.gid =>
                {
                    conflicts += 1;
                }
                Some(_) => {}
                None => {
                    candidates.insert(candidate.target.clone(), candidate);
                }
            }
        }
    }

    let mut skipped = 0usize;
    let mut local_conflicts = 0usize;
    let mut failed = 0usize;

    for candidate in candidates
        .values()
        .filter(|candidate| matches!(candidate.kind, EtcKind::Directory))
    {
        match ensure_etc_parent(paths, &candidate.target)
            .and_then(|host| apply_etc_dir(candidate, &host))
        {
            Ok(()) => {}
            Err(_) => skipped += 1,
        }
    }

    for candidate in candidates.values() {
        let (old_value, expected_meta, new_bytes, new_link) = match &candidate.kind {
            EtcKind::Directory => continue,
            EtcKind::File { .. } => {
                let host = match ensure_etc_parent(paths, &candidate.target) {
                    Ok(host) => host,
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                };
                match fs::symlink_metadata(&host) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        let bytes = match fs::read(&candidate.source) {
                            Ok(bytes) => bytes,
                            Err(_) => {
                                failed += 1;
                                continue;
                            }
                        };
                        match create_host_file(candidate, &host, &bytes) {
                            Ok(()) => {}
                            Err(_) => failed += 1,
                        }
                        continue;
                    }
                    Ok(meta) if meta.file_type().is_file() => {
                        let old_value =
                            old_values.get(&(candidate.package.clone(), candidate.target.clone()));
                        let Some(EtcValue::File(old_bytes)) = old_value else {
                            if old_value.is_some() {
                                local_conflicts += 1;
                                match fs::read(&candidate.source)
                                    .map_err(anyhow::Error::from)
                                    .and_then(|bytes| write_etc_new_default_file(candidate, &host, &bytes))
                                {
                                    Ok(sidecar) => crate::util::warn(format_args!(
                                        "/etc conflict: {} from package {} differs from the previous package default; kept the host file and wrote the new default to {}",
                                        candidate.target, candidate.package, sidecar.display()
                                    )),
                                    Err(error) => {
                                        failed += 1;
                                        crate::util::warn(format_args!(
                                            "/etc conflict: {} from package {} differs from the previous package default; writing the new default failed: {error:#}",
                                            candidate.target, candidate.package
                                        ));
                                    }
                                }
                            } else {
                                skipped += 1;
                            }
                            continue;
                        };
                        let bytes = match fs::read(&candidate.source) {
                            Ok(bytes) => bytes,
                            Err(_) => {
                                failed += 1;
                                continue;
                            }
                        };
                        if !same_host_file(&host, old_bytes) {
                            if fs::read(&host).ok().as_deref() == Some(bytes.as_slice()) {
                                continue;
                            }
                            local_conflicts += 1;
                            match write_etc_new_default_file(candidate, &host, &bytes) {
                                Ok(sidecar) => crate::util::warn(format_args!(
                                    "/etc conflict: {} from package {} was modified locally; kept the host file and wrote the new default to {}",
                                    candidate.target, candidate.package, sidecar.display()
                                )),
                                Err(error) => {
                                    failed += 1;
                                    crate::util::warn(format_args!(
                                        "/etc conflict: {} from package {} was modified locally; writing the new default failed: {error:#}",
                                        candidate.target, candidate.package
                                    ));
                                }
                            }
                            continue;
                        }
                        if bytes == *old_bytes {
                            continue;
                        }
                        (old_bytes.clone(), meta, bytes, None)
                    }
                    Ok(_) => {
                        if old_values
                            .contains_key(&(candidate.package.clone(), candidate.target.clone()))
                        {
                            local_conflicts += 1;
                            match fs::read(&candidate.source)
                                .map_err(anyhow::Error::from)
                                .and_then(|bytes| write_etc_new_default_file(candidate, &host, &bytes))
                            {
                                Ok(sidecar) => crate::util::warn(format_args!(
                                    "/etc conflict: {} from package {} differs from the previous package default; kept the host path and wrote the new default to {}",
                                    candidate.target, candidate.package, sidecar.display()
                                )),
                                Err(error) => {
                                    failed += 1;
                                    crate::util::warn(format_args!(
                                        "/etc conflict: {} from package {} differs from the previous package default; writing the new default failed: {error:#}",
                                        candidate.target, candidate.package
                                    ));
                                }
                            }
                        } else {
                            skipped += 1;
                        }
                        continue;
                    }
                    Err(_) => {
                        failed += 1;
                        continue;
                    }
                }
            }
            EtcKind::Symlink { target: new_target } => {
                let host = match ensure_etc_parent(paths, &candidate.target) {
                    Ok(host) => host,
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                };
                if validate_etc_link_target(paths, &candidate.target, new_target).is_err() {
                    continue;
                }
                match fs::symlink_metadata(&host) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        match create_host_symlink(candidate, &host, new_target) {
                            Ok(()) => {}
                            Err(_) => failed += 1,
                        }
                        continue;
                    }
                    Ok(meta) if meta.file_type().is_symlink() => {
                        let old_value =
                            old_values.get(&(candidate.package.clone(), candidate.target.clone()));
                        let Some(EtcValue::Symlink(old_target)) = old_value else {
                            if old_value.is_some() {
                                local_conflicts += 1;
                                match write_etc_new_default_symlink(candidate, &host, new_target) {
                                    Ok(sidecar) => crate::util::warn(format_args!(
                                        "/etc conflict: {} from package {} differs from the previous package default; kept the host symlink and wrote the new default to {}",
                                        candidate.target, candidate.package, sidecar.display()
                                    )),
                                    Err(error) => {
                                        failed += 1;
                                        crate::util::warn(format_args!(
                                            "/etc conflict: {} from package {} differs from the previous package default; writing the new default failed: {error:#}",
                                            candidate.target, candidate.package
                                        ));
                                    }
                                }
                            } else {
                                skipped += 1;
                            }
                            continue;
                        };
                        let current = fs::read_link(&host).ok();
                        if current.as_deref() != Some(Path::new(old_target)) {
                            if current.as_deref() == Some(Path::new(new_target)) {
                                continue;
                            }
                            local_conflicts += 1;
                            match write_etc_new_default_symlink(candidate, &host, new_target) {
                                Ok(sidecar) => crate::util::warn(format_args!(
                                    "/etc conflict: {} from package {} was modified locally; kept the host symlink and wrote the new default to {}",
                                    candidate.target, candidate.package, sidecar.display()
                                )),
                                Err(error) => {
                                    failed += 1;
                                    crate::util::warn(format_args!(
                                        "/etc conflict: {} from package {} was modified locally; writing the new default failed: {error:#}",
                                        candidate.target, candidate.package
                                    ));
                                }
                            }
                            continue;
                        }
                        if new_target == old_target {
                            continue;
                        }
                        (
                            old_target.clone().into_bytes(),
                            meta,
                            Vec::new(),
                            Some(new_target.clone()),
                        )
                    }
                    Ok(_) => {
                        if old_values
                            .contains_key(&(candidate.package.clone(), candidate.target.clone()))
                        {
                            local_conflicts += 1;
                            match write_etc_new_default_symlink(candidate, &host, new_target) {
                                Ok(sidecar) => crate::util::warn(format_args!(
                                    "/etc conflict: {} from package {} differs from the previous package default; kept the host path and wrote the new default to {}",
                                    candidate.target, candidate.package, sidecar.display()
                                )),
                                Err(error) => {
                                    failed += 1;
                                    crate::util::warn(format_args!(
                                        "/etc conflict: {} from package {} differs from the previous package default; writing the new default failed: {error:#}",
                                        candidate.target, candidate.package
                                    ));
                                }
                            }
                        } else {
                            skipped += 1;
                        }
                        continue;
                    }
                    Err(_) => {
                        failed += 1;
                        continue;
                    }
                }
            }
        };

        if let Some(new_target) = new_link {
            match replace_host_symlink(
                candidate,
                &paths.under_path(Path::new(&candidate.target)),
                &String::from_utf8_lossy(&old_value),
                &new_target,
            ) {
                Ok(()) => {}
                Err(_) => failed += 1,
            }
        } else {
            match replace_host_file(
                candidate,
                &paths.under_path(Path::new(&candidate.target)),
                &old_value,
                &expected_meta,
                &new_bytes,
            ) {
                Ok(()) => {}
                Err(_) => failed += 1,
            }
        }
    }

    if skipped > 0 || failed > 0 || conflicts > 0 || local_conflicts > 0 {
        crate::util::warn(format_args!(
            "/etc sync skipped {skipped}, failed {failed}, conflicts {conflicts}, local conflicts {local_conflicts}"
        ));
    }
    Ok(())
}
