use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::super::host_integration;
use super::super::layout;
use super::super::plan::{ContainerPlan, PlanEntryKind, PlanEntryOrigin};
use super::super::policy::Policy;
use crate::paths::Paths;

pub(crate) fn logical_path(paths: &Paths, path: &Path) -> String {
    if paths.root == Path::new("/") {
        return path.to_string_lossy().to_string();
    }
    let relative = path.strip_prefix(&paths.root).unwrap_or(path);
    format!("/{}", relative.to_string_lossy())
}

pub(crate) fn command_bare_path(
    paths: &Paths,
    plan: &ContainerPlan,
    target: &str,
    command: &str,
) -> PathBuf {
    plan.entries
        .iter()
        .find(|entry| entry.target == target)
        .and_then(|entry| entry.host_path.as_deref())
        .and_then(|path| host_integration::validate_entry_path(path).ok())
        .map(|path| paths.under_path(Path::new(&path)))
        .unwrap_or_else(|| layout::command_bare_launcher(paths, command))
}

pub(crate) fn active_command_launchers(
    paths: &Paths,
    plan: &ContainerPlan,
    name: &str,
    id: &str,
    commands: &[String],
    entries: &[layout::ContainerEntry],
) -> Result<Vec<host_integration::LauncherSpec>> {
    let mut specs = Vec::new();
    for target in commands {
        let Some(command) = layout::command_name(target) else {
            crate::util::warn(format_args!(
                "skipping command without a valid host launcher name: {target}"
            ));
            continue;
        };
        let qualified = layout::command_qualified_launcher(paths, &command, layout::short_id(id));
        if fs::symlink_metadata(&qualified).is_ok()
            && !host_integration::is_portalis_launcher_body(&qualified)
        {
            bail!(
                "refusing to replace {}; it is not a Portalis launcher",
                qualified.display()
            );
        }
        let bare = command_bare_path(paths, plan, target, &command);
        let conflict = host_integration::bare_launcher_conflict(
            paths, &command, name, id, entries,
        )?;
        if conflict {
            crate::util::warn(format_args!(
                "host command {command} is occupied; use the qualified launcher {}",
                qualified.display()
            ));
        }
        specs.push(host_integration::LauncherSpec {
            qualified,
            bare: Some(bare),
            target: target.clone(),
            activate_bare: !conflict,
        });
    }
    Ok(specs)
}

pub(crate) fn archived_command_launchers(
    paths: &Paths,
    previous: &layout::ContainerEntry,
    new_bare_paths: &[PathBuf],
) -> Result<(
    Vec<host_integration::LauncherSpec>,
    Vec<PathBuf>,
    Vec<PathBuf>,
)> {
    let name = &previous.manifest.plan.metadata.name;
    let short = layout::short_id(&previous.id);
    let mut specs = Vec::new();
    let mut bare_paths = Vec::new();
    if !previous.manifest.commands.is_empty() {
        for target in layout::launcher_commands(&previous.manifest) {
            let Some(command) = layout::command_name(&target) else {
                continue;
            };
            let bare = command_bare_path(paths, &previous.manifest.plan, &target, &command);
            specs.push(host_integration::LauncherSpec {
                qualified: layout::command_qualified_launcher(paths, &command, short),
                bare: None,
                target,
                activate_bare: false,
            });
            bare_paths.push(bare);
        }
    } else if let Some(target) = previous.manifest.entry.clone() {
        specs.push(host_integration::LauncherSpec {
            qualified: layout::qualified_launcher(paths, name, short),
            bare: None,
            target,
            activate_bare: false,
        });
        bare_paths.push(layout::launcher_path(paths, &previous.manifest));
    }
    let mut removals = Vec::new();
    for bare in bare_paths {
        if new_bare_paths.iter().any(|path| path == &bare) {
            continue;
        }
        let Ok(body) = read_optional_entry(&bare) else {
            continue;
        };
        let Some(body) = body else {
            continue;
        };
        if !is_portalis_launcher(&body) {
            continue;
        }
        let owned = host_integration::launcher_owner_id(&body)
            .is_some_and(|owner| owner == previous.id);
        if owned {
            removals.push(bare);
        }
    }
    let mut touched: Vec<PathBuf> = specs.iter().map(|spec| spec.qualified.clone()).collect();
    touched.extend(removals.iter().cloned());
    Ok((specs, removals, touched))
}

pub(crate) fn ensure_container_destination_absent(destination: &Path) -> Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(_) => bail!("container already exists: {}", destination.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", destination.display())),
    }
}

pub(crate) fn find_entry(plan: &ContainerPlan) -> Option<String> {
    let mut candidates: Vec<String> = Vec::new();
    for entry in &plan.entries {
        if entry.origin != PlanEntryOrigin::Package
            || !matches!(
                entry.kind,
                PlanEntryKind::File { .. } | PlanEntryKind::Symlink { .. }
            )
            || entry.mode & 0o111 == 0
        {
            continue;
        }
        if !(entry.target.starts_with("/usr/bin/")
            || entry.target.starts_with("/bin/")
            || entry.target.starts_with("/usr/local/bin/"))
        {
            continue;
        }
        let Some(name) = Path::new(&entry.target).file_name() else {
            continue;
        };
        if name.to_string_lossy() == plan.metadata.name {
            return Some(entry.target.clone());
        }
        candidates.push(entry.target.clone());
    }
    // Accept an automatic entry only when exactly one executable candidate exists.
    if candidates.len() == 1 {
        candidates.pop()
    } else {
        None
    }
}

pub(crate) fn find_host_entry(plan: &ContainerPlan) -> Option<String> {
    let target = find_entry(plan)?;
    plan.entries
        .iter()
        .find(|entry| entry.target == target)
        .and_then(|entry| entry.host_path.clone())
}

fn ensure_portalis_entry(entry: &Path) -> Result<()> {
    if let Some(body) = read_optional_entry(entry)? {
        if !is_portalis_launcher(&body) {
            bail!(
                "refusing to replace {}; it is not a Portalis launcher",
                entry.display()
            );
        }
    }
    Ok(())
}

pub(crate) fn write_entry_with_policy(
    entry: &Path,
    name: &str,
    root: &Path,
    target: &str,
    policy: &Policy,
) -> Result<()> {
    ensure_portalis_entry(entry)?;
    let Some(parent) = entry.parent() else {
        bail!("entry path has no parent: {}", entry.display());
    };
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let container = match layout::read_manifest_file(&root.join("manifest.json")) {
        Ok(manifest) => manifest.id,
        Err(_) => root
            .parent()
            .and_then(Path::file_name)
            .and_then(|id| id.to_str())
            .ok_or_else(|| anyhow::anyhow!("container root has no UTF-8 id: {}", root.display()))?
            .to_string(),
    };
    let body = crate::container::launcher::script(&container, name, root, target, policy)?;
    let temporary = entry.with_extension(format!("{}.tmp", std::process::id()));
    let mut created = false;
    let result = (|| -> Result<()> {
        let mut file = crate::util::create_private(&temporary)?;
        created = true;
        use std::io::Write;
        file.write_all(body.as_bytes())
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("flushing {}", temporary.display()))?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))
            .with_context(|| format!("setting permissions on {}", temporary.display()))?;
        fs::rename(&temporary, entry).with_context(|| format!("publishing {}", entry.display()))?;
        crate::util::sync_dir(parent).with_context(|| format!("syncing {}", parent.display()))?;
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub(crate) fn is_portalis_launcher(body: &[u8]) -> bool {
    let marker = b"# portalis-container-id=";
    body.split(|byte| *byte == b'\n')
        .any(|line| line.starts_with(marker))
        || body.starts_with(b"#!/bin/sh\n# moirse launcher for ")
}

pub(crate) fn read_optional_entry(entry: &Path) -> Result<Option<Vec<u8>>> {
    match crate::util::read_regular_nofollow(entry) {
        Ok(body) => Ok(Some(body)),
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            Ok(None)
        }
        Err(error) => Err(error).with_context(|| format!("reading {}", entry.display())),
    }
}

pub(crate) fn restore_entry(entry: &Path, content: Option<&[u8]>) -> Result<()> {
    ensure_portalis_entry(entry)?;
    match content {
        Some(content) => {
            let parent = entry
                .parent()
                .ok_or_else(|| anyhow::anyhow!("entry path has no parent: {}", entry.display()))?;
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
            let temporary = entry.with_extension(format!("{}.rollback", std::process::id()));
            let mut created = false;
            let result = (|| -> Result<()> {
                let mut file = crate::util::create_private(&temporary)?;
                created = true;
                use std::io::Write;
                file.write_all(content)
                    .with_context(|| format!("writing {}", temporary.display()))?;
                file.sync_all()
                    .with_context(|| format!("flushing {}", temporary.display()))?;
                fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))?;
                fs::rename(&temporary, entry)
                    .with_context(|| format!("restoring {}", entry.display()))?;
                crate::util::sync_dir(parent)
                    .with_context(|| format!("syncing {}", parent.display()))?;
                Ok(())
            })();
            if result.is_err() && created {
                let _ = fs::remove_file(&temporary);
            }
            result
        }
        None => match fs::symlink_metadata(entry) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("reading {}", entry.display())),
            Ok(_) => match fs::remove_file(entry) {
                Ok(()) => {
                    if let Some(parent) = entry.parent() {
                        crate::util::sync_dir(parent)?;
                    }
                    Ok(())
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error).with_context(|| format!("removing {}", entry.display())),
            },
        },
    }
}
