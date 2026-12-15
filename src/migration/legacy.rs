use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use super::unified::copy_tree;
use super::{LEGACY_BUILDS, LEGACY_DB, LEGACY_LOG_ROOT, LEGACY_STATE, OLD_DATA};
use crate::paths::Paths;

pub(super) fn migrate_legacy_containers(paths: &Paths) -> Result<()> {
    let root = paths.under_path(Path::new(OLD_DATA)).join("containers");
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", root.display())),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if !entry.file_type()?.is_dir() || path.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.')) {
            continue;
        }
        let manifest_path = path.join("manifest.json");
        if !manifest_path.exists() {
            continue;
        }
        let manifest = crate::container::layout::read_manifest_file(&manifest_path)?;
        let name = manifest.plan.metadata.name.clone();
        let version = manifest.plan.metadata.version.clone();
        let dir = crate::container::layout::directory_name(&name, &version, &manifest.id);
        let active_id = legacy_launcher_id(paths, &name);
        let is_active = active_id.as_deref() == Some(manifest.id.as_str());
        let destination = if is_active {
            crate::container::layout::active_container_path(paths, &name, &dir)
        } else {
            crate::container::layout::archive_container_path(paths, &name, &dir)
        };
        if destination.exists() {
            continue;
        }
        copy_tree(&path.join("root"), &destination)?;
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        copy_tree(&manifest_path, &destination.join("manifest.json"))?;
        let mut migrated = manifest;
        if migrated.host_entry.is_none() {
            migrated.host_entry = migrated.entry.clone();
        }
        crate::container::layout::write_manifest_at_with_host(
            &destination.join("manifest.json"),
            &migrated.id,
            migrated.archive_sha256.clone(),
            migrated.entry.clone(),
            migrated.host_entry.clone(),
            &migrated.plan,
            migrated.permissions.clone(),
        )?;
        if is_active {
            if let Some(target) = &migrated.entry {
                let policy = migrated.permissions.policy()?;
                let host_entry = migrated
                    .host_entry
                    .as_deref()
                    .unwrap_or(target.as_str());
                let bare = paths.under_path(Path::new(host_entry));
                let qualified = crate::container::layout::qualified_launcher(
                    paths,
                    &name,
                    crate::container::layout::short_id(&migrated.id),
                );
                crate::container::install::write_entry_with_policy(
                    &qualified,
                    &name,
                    &destination,
                    target,
                    &policy,
                )?;
                crate::container::install::write_entry_with_policy(
                    &bare,
                    &name,
                    &destination,
                    target,
                    &policy,
                )?;
            }
        }
    }
    Ok(())
}

fn legacy_launcher_id(paths: &Paths, name: &str) -> Option<String> {
    let path = paths.under_path(Path::new(&format!("/usr/local/bin/{name}")));
    let body = fs::read(path).ok()?;
    let mut ids = body
        .split(|byte| *byte == b'\n')
        .filter_map(|line| line.strip_prefix(b"# portalis-container-id="));
    let id = std::str::from_utf8(ids.next()?).ok()?.to_string();
    if ids.next().is_some() { return None; }
    Some(id)
}

pub(super) struct Legacy {
    pub(super) state: PathBuf,
    pub(super) db: PathBuf,
    pub(super) log_root: PathBuf,
    pub(super) builds: PathBuf,
    pub(super) containers: PathBuf,
    pub(super) backup: PathBuf,
}

impl Legacy {
    pub(super) fn new(paths: &Paths) -> Self {
        Self {
            state: paths.under_path(Path::new(LEGACY_STATE)),
            db: paths.under_path(Path::new(LEGACY_DB)),
            log_root: paths.under_path(Path::new(LEGACY_LOG_ROOT)),
            builds: paths.under_path(Path::new(LEGACY_BUILDS)),
            containers: paths.under_path(Path::new("/var/lib/portalis/containers")),
            backup: paths.under_path(Path::new("/var/lib/portalis/backup")),
        }
    }

    pub(super) fn has_data(&self) -> Result<bool> {
        for path in [&self.db, &self.builds] {
            if let Ok(entries) = fs::read_dir(path) {
                if entries.flatten().next().is_some() {
                    return Ok(true);
                }
            }
        }
        if let Ok(entries) = fs::read_dir(&self.state) {
            for entry in entries.flatten() {
                if entry.file_name() != "lock" {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub(super) fn any(&self) -> Result<bool> {
        for path in [&self.state, &self.db, &self.builds] {
            match fs::symlink_metadata(path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    bail!(
                        "refusing to migrate a symlinked legacy path: {}",
                        path.display()
                    )
                }
                Ok(_) => return Ok(true),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("inspecting {}", path.display()))
                }
            }
        }
        Ok(false)
    }
}
