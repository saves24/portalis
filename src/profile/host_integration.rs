//! Applies current-profile sysusers/tmpfiles integration.
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Result};

use crate::paths::Paths;
use crate::profile::model::{profile_name, read_current_manifest};
use crate::store::layout::list_entries;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfigKind {
    Sysusers,
    Tmpfiles,
}

impl ConfigKind {
    fn prefix(self) -> &'static str {
        match self {
            ConfigKind::Sysusers => "/usr/lib/sysusers.d/",
            ConfigKind::Tmpfiles => "/usr/lib/tmpfiles.d/",
        }
    }

    fn dir(self) -> &'static str {
        match self {
            ConfigKind::Sysusers => "sysusers.d",
            ConfigKind::Tmpfiles => "tmpfiles.d",
        }
    }
}

pub(crate) fn apply(paths: &Paths) -> Result<bool> {
    if paths.is_user() || paths.root != Path::new("/") {
        return Ok(false);
    }
    let Some(manifest) = read_current_manifest(paths, &profile_name(paths))? else {
        return Ok(false);
    };

    let entries = list_entries(paths)?;
    let mut sysusers = BTreeSet::new();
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
        sysusers.extend(capability.sysusers.iter().cloned());
        tmpfiles.extend(capability.tmpfiles.iter().cloned());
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
        sysusers_hosts.push(host);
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

    Ok(ran)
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
    let expected = current
        .join("sw")
        .join("lib")
        .join(kind.dir())
        .join(relative);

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

pub(super) fn tmpfiles_config_dir_rules(text: &str) -> Result<Vec<String>> {
    let mut dirs = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains('\\') || line.contains('\'') || line.contains('"') {
            bail!("line {} uses escapes or quoting", index + 1);
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if !(5..=7).contains(&fields.len()) {
            bail!(
                "line {} has {} fields, expected 5..=7",
                index + 1,
                fields.len()
            );
        }
        let rule = fields[0];
        if rule != "d" && rule != "d-" {
            bail!(
                "line {} uses rule type {rule}; only d or d- are allowed",
                index + 1
            );
        }
        let path = fields[1];
        dirs.push(path.to_string());
        if !path.starts_with("/var/") || path == "/var" {
            bail!("line {} has path {path}; it must be under /var/", index + 1);
        }
        if path.contains(['*', '?', '[', ']', '{', '}', '%']) {
            bail!(
                "line {} has path {path} with glob or specifier characters",
                index + 1
            );
        }
        if path.chars().any(char::is_control) {
            bail!("line {} has path {path} with control characters", index + 1);
        }
        let mut path_components = Path::new(path).components();
        if !matches!(path_components.next(), Some(Component::RootDir))
            || path_components.any(|component| !matches!(component, Component::Normal(_)))
        {
            bail!(
                "line {} has path {path} with relative or empty components",
                index + 1
            );
        }
        let mode = fields[2];
        if mode.len() < 3
            || mode.len() > 4
            || !mode.bytes().all(|byte| (b'0'..=b'7').contains(&byte))
        {
            bail!(
                "line {} has mode {mode}; expected 3..=4 octal digits",
                index + 1
            );
        }
        for (position, field) in [(3, fields[3]), (4, fields[4])] {
            if field.is_empty() || field == "-" || field.contains('/') {
                bail!(
                    "line {} has invalid user/group field {field} in position {}",
                    index + 1,
                    position
                );
            }
        }
        if let Some(age) = fields.get(5) {
            if *age != "-" {
                bail!("line {} has age {age}; only - is allowed", index + 1);
            }
        }
        if let Some(arg) = fields.get(6) {
            if *arg != "-" {
                bail!("line {} has argument {arg}; only - is allowed", index + 1);
            }
        }
    }
    Ok(dirs)
}

pub(super) fn tmpfiles_config_is_allowed(text: &str) -> Result<()> {
    tmpfiles_config_dir_rules(text).map(|_| ())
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
