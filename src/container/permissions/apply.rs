use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::plan::{self, PlannedChanges};
use crate::container::permission_data::PermissionSet;
use crate::container::layout;
use crate::container::mutation::MutationJournal;
use crate::container::{host_integration, install};
use crate::paths::Paths;

pub(super) fn mutate<F>(paths: &Paths, selectors: &[String], update: F) -> Result<()>
where
    F: Fn(&mut PermissionSet) -> Result<()>,
{
    let PlannedChanges { changes, all_entries } = plan::plan_changes(paths, selectors, update)?;
    if changes.is_empty() {
        return Ok(());
    }

    let mut journal = MutationJournal::begin(paths, "permissions")?;
    for change in &changes {
        journal.record(paths, &change.manifest_path)?;
        if !change.command_launchers.is_empty() {
            for launcher in &change.command_launchers {
                journal.record(paths, &launcher.qualified)?;
                if launcher.activate_bare {
                    journal.record(paths, &launcher.bare)?;
                }
            }
        } else {
            journal.record(paths, &change.qualified)?;
            if change.qualified_active {
                journal.record(paths, &change.bare)?;
            }
        }
    }

    let mut written_manifests: Vec<usize> = Vec::new();
    let mut written_entries: Vec<usize> = Vec::new();
    let mut created_os_release: Vec<usize> = Vec::new();
    let result = (|| -> Result<()> {
        for (index, change) in changes.iter().enumerate() {
            layout::write_manifest(paths, &change.entry.id, &change.entry.manifest)?;
            written_manifests.push(index);
        }
        for (index, change) in changes.iter().enumerate() {
            if change.create_os_release {
                create_os_release(&layout::root(paths, &change.entry.id))?;
                created_os_release.push(index);
            }
            let root = layout::root(paths, &change.entry.id);
            if !change.command_launchers.is_empty() {
                for launcher in &change.command_launchers {
                    if !launcher.activate_bare {
                        continue;
                    }
                    if let Some(body) = install::read_optional_entry(&launcher.bare)? {
                        if !install::is_portalis_launcher(&body) {
                            bail!(
                                "refusing to replace {}; it is not a Portalis launcher",
                                launcher.bare.display()
                            );
                        }
                        if let Some(owner) =
                            host_integration::launcher_owner_id(&body)
                        {
                            let same_software = owner == change.entry.id
                                || all_entries.iter().any(|entry| {
                                    entry.id == owner
                                        && entry.manifest.plan.metadata.name
                                            == change.entry.manifest.plan.metadata.name
                                });
                            if !same_software {
                                bail!(
                                    "refusing to replace {}; it belongs to another Portalis container",
                                    launcher.bare.display()
                                );
                            }
                        }
                    }
                }
                let specs: Vec<_> = change
                    .command_launchers
                    .iter()
                    .map(|launcher| host_integration::LauncherSpec {
                        qualified: launcher.qualified.clone(),
                        bare: Some(launcher.bare.clone()),
                        target: launcher.target.clone(),
                        activate_bare: launcher.activate_bare,
                    })
                    .collect();
                host_integration::write_launchers(
                    paths,
                    &change.entry.id,
                    &root,
                    &change.entry.manifest.plan.metadata.name,
                    &specs,
                    &[],
                    &change.policy,
                )?;
                written_entries.push(index);
            } else {
                let target = change.entry.manifest.entry.as_deref();
                if let Some(target) = target {
                    host_integration::write_launcher_pair(
                        paths,
                        &change.entry.id,
                        &change.qualified,
                        &change.bare,
                        &change.entry.manifest.plan.metadata.name,
                        &root,
                        target,
                        &change.policy,
                        change.qualified_active,
                    )?;
                    written_entries.push(index);
                }
            }
        }
        Ok(())
    })();

    if let Err(error) = result {
        let mut rollback_errors = Vec::new();
        for index in written_entries.iter().rev() {
            let change = &changes[*index];
            if !change.command_launchers.is_empty() {
                for launcher in change.command_launchers.iter().rev() {
                    if let Err(rollback) =
                        restore(&launcher.qualified, &launcher.old_qualified, 0o755)
                    {
                        rollback_errors
                            .push(format!("{}: {rollback:#}", launcher.qualified.display()));
                    }
                    if launcher.activate_bare {
                        if let Err(rollback) =
                            restore(&launcher.bare, &launcher.old_bare, 0o755)
                        {
                            rollback_errors
                                .push(format!("{}: {rollback:#}", launcher.bare.display()));
                        }
                    }
                }
            } else {
                if let Err(rollback) = restore(&change.qualified, &change.old_qualified, 0o755) {
                    rollback_errors.push(format!("{}: {rollback:#}", change.qualified.display()));
                }
                if change.qualified_active {
                    if let Err(rollback) = restore(&change.bare, &change.old_bare, 0o755) {
                        rollback_errors.push(format!("{}: {rollback:#}", change.bare.display()));
                    }
                }
            }
        }
        for index in created_os_release.iter().rev() {
            let change = &changes[*index];
            let path = layout::root(paths, &change.entry.id).join("etc/os-release");
            if let Err(rollback) = remove_file_if_present(&path) {
                rollback_errors.push(format!("{}: {rollback:#}", path.display()));
            }
        }
        for index in written_manifests.iter().rev() {
            let change = &changes[*index];
            if let Err(rollback) = restore(
                &change.manifest_path,
                &Some(change.old_manifest.clone()),
                0o600,
            ) {
                rollback_errors.push(format!("{}: {rollback:#}", change.manifest_path.display()));
            }
        }
        if !rollback_errors.is_empty() {
            return Err(anyhow::anyhow!(
                "permission update failed: {error:#}; rollback was incomplete: {}",
                rollback_errors.join("; ")
            ));
        }
        return Err(error);
    }

    for change in &changes {
        let name = &change.entry.manifest.plan.metadata.name;
        say!("updated {}", layout::selector(name, &change.entry.id));
    }
    journal.commit()?;
    Ok(())
}

fn restore(path: &Path, content: &Option<Vec<u8>>, mode: u32) -> Result<()> {
    match content {
        Some(content) => write_private_atomic(path, content, mode),
        None => {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => {
                    return Err(error).with_context(|| format!("removing {}", path.display()))
                }
            }
            if let Some(parent) = path.parent() {
                crate::util::sync_dir(parent)?;
            }
            Ok(())
        }
    }
}

fn write_private_atomic(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut created = false;
    let result = (|| -> Result<()> {
        use std::io::Write;
        let mut file = crate::util::create_private(&temporary)?;
        created = true;
        file.write_all(content)
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("flushing {}", temporary.display()))?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))?;
        fs::rename(&temporary, path).with_context(|| format!("publishing {}", path.display()))?;
        if let Some(parent) = path.parent() {
            crate::util::sync_dir(parent)?;
        }
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub(super) fn create_os_release(root: &Path) -> Result<()> {
    let path = root.join("etc/os-release");
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("os-release path has no parent"))?;
    crate::container::root::ensure_directory_tree(parent)?;
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .with_context(|| format!("creating {}", path.display()))?;
    if let Err(error) = file.sync_all() {
        let cleanup = fs::remove_file(&path);
        return match cleanup {
            Ok(()) => Err(error).with_context(|| format!("flushing {}", path.display())),
            Err(cleanup) => Err(anyhow::anyhow!(
                "flushing {} failed: {error}; removing the new file failed: {cleanup}",
                path.display()
            )),
        };
    }
    if let Err(error) = crate::util::sync_dir(parent) {
        let cleanup = fs::remove_file(&path);
        return match cleanup {
            Ok(()) => Err(error).with_context(|| format!("syncing {}", parent.display())),
            Err(cleanup) => Err(anyhow::anyhow!(
                "syncing {} failed: {error:#}; removing the new file {} failed: {cleanup}",
                parent.display(),
                path.display()
            )),
        };
    }
    Ok(())
}

fn remove_file_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                crate::util::sync_dir(parent)?;
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}
