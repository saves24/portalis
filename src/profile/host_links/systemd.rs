use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::paths::Paths;

use super::Desired;

pub(super) const STORE_DROP_IN_NAME: &str = "10-portalis-exec-paths.conf";
pub(super) const STORE_DROP_IN_MARKER: &str = "# Managed by Portalis.";

pub(super) fn store_drop_in_content() -> String {
    format!(
        "{STORE_DROP_IN_MARKER}\n[Service]\nExecPaths={}\n",
        crate::paths::STORES_DIR
    )
}

pub(super) fn unit_has_noexec_paths(path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    text.lines().any(|line| {
        let line = line.trim();
        !line.starts_with('#')
            && line.split_once('=').is_some_and(|(key, value)| {
                key.trim().eq_ignore_ascii_case("NoExecPaths") && !value.trim().is_empty()
            })
    })
}

pub(super) fn systemd_store_drop_ins(
    profile_root: &Path,
    paths: &Paths,
    desired: &[Desired],
) -> BTreeMap<PathBuf, String> {
    let content = store_drop_in_content();
    let mut expected = BTreeMap::new();
    for want in desired {
        let host = want.host_path(paths);
        let Ok(rel) = host.strip_prefix("/usr/lib/systemd/system") else {
            continue;
        };
        if rel.extension().is_none_or(|ext| ext != "service") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&host) else {
            continue;
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        let Ok(link) = fs::read_link(&host) else {
            continue;
        };
        if !link.starts_with(profile_root) || !unit_has_noexec_paths(&want.target) {
            continue;
        }
        let unit = rel.to_string_lossy();
        let path = Path::new("/etc/systemd/system")
            .join(format!("{unit}.d"))
            .join(STORE_DROP_IN_NAME);
        expected.insert(path, content.clone());
    }
    expected
}

pub(crate) fn sync_systemd_store_drop_ins(
    profile_root: &Path,
    paths: &Paths,
    desired: &[Desired],
) -> Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    let expected = systemd_store_drop_ins(profile_root, paths, desired);
    let mut changed = false;
    for (path, content) in &expected {
        let Some(dir) = path.parent() else {
            continue;
        };
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        if fs::symlink_metadata(dir)
            .is_ok_and(|meta| meta.is_dir() && meta.permissions().mode() & 0o7777 != 0o755)
        {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755))
                .with_context(|| format!("setting the mode of {}", dir.display()))?;
        }
        if fs::read_to_string(path).ok().as_deref() == Some(content.as_str()) {
            continue;
        }
        fs::write(path, content).with_context(|| format!("writing {}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))
            .with_context(|| format!("setting the mode of {}", path.display()))?;
        changed = true;
    }
    if let Ok(entries) = fs::read_dir("/etc/systemd/system") {
        for entry in entries.flatten() {
            let dir = entry.path();
            if !dir
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(".d"))
                || dir.is_symlink()
            {
                continue;
            }
            let path = dir.join(STORE_DROP_IN_NAME);
            if expected.contains_key(&path) || !path.is_file() {
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            if text.contains(STORE_DROP_IN_MARKER) {
                fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
                let _ = fs::remove_dir(&dir);
                changed = true;
            }
        }
    }
    Ok(changed)
}

/// Runs `systemctl daemon-reload` directly when running as root.
pub(crate) fn reload_systemd() -> bool {
    // Safety: geteuid reads the process credentials.
    if unsafe { libc::geteuid() } != 0 {
        return false;
    }
    let Some(systemctl) = crate::util::trusted_program("systemctl") else {
        crate::util::warn(format_args!(
            "cannot find a trusted systemctl; run 'sudo systemctl daemon-reload' manually"
        ));
        return false;
    };
    match std::process::Command::new(systemctl)
        .arg("daemon-reload")
        .status()
    {
        Ok(status) if status.success() => true,
        Ok(status) => {
            crate::util::warn(format_args!("systemctl daemon-reload exited with {status}"));
            false
        }
        Err(error) => {
            crate::util::warn(format_args!("systemctl daemon-reload failed: {error}"));
            false
        }
    }
}
