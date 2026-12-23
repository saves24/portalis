use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::super::host_integration;
use super::super::layout;
use super::super::plan::{PlanEntryKind, PlanEntryOrigin, StorePlan};
use crate::paths::Paths;

pub(crate) fn logical_path(paths: &Paths, path: &Path) -> String {
    paths.logical_path(path)
}

pub(crate) fn command_bare_path(
    paths: &Paths,
    plan: &StorePlan,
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

fn target_is_elf(plan: &StorePlan, target: &str, store_path: Option<&Path>) -> bool {
    plan.entries
        .iter()
        .find(|entry| entry.target == target)
        .map(|entry| {
            crate::elf::is_elf(&entry.source)
                || store_path
                    .map(|store| crate::elf::is_elf(&store.join(target.trim_start_matches('/'))))
                    .unwrap_or(false)
        })
        .unwrap_or(false)
}

pub(crate) fn active_command_launchers(
    paths: &Paths,
    plan: &StorePlan,
    name: &str,
    id: &str,
    commands: &[String],
    entries: &[layout::StoreEntry],
) -> Result<Vec<host_integration::LauncherSpec>> {
    let mut specs = Vec::new();
    for target in commands {
        let Some(command) = layout::command_name(target) else {
            crate::util::warn(format_args!(
                "skipping command without a valid host launcher name: {target}"
            ));
            continue;
        };
        if plan.target_requires_privileged_runtime(target) {
            let store_path = entries
                .iter()
                .find(|store| store.id == id)
                .map(|store| store.path.as_path());
            if !target_is_elf(plan, target, store_path) {
                crate::util::warn(format_args!(
                    "command {target} keeps privileged metadata but is not an ELF target; skipping launcher"
                ));
                continue;
            }
        }
        let bare = command_bare_path(paths, plan, target, &command);
        let conflict =
            host_integration::bare_launcher_conflict(paths, &command, name, id, entries)?;
        if conflict {
            crate::util::warn(format_args!(
                "host command {command} is occupied; skipping its launcher"
            ));
            continue;
        }
        specs.push(host_integration::LauncherSpec {
            qualified: bare,
            bare: None,
            target: target.clone(),
            activate_bare: false,
        });
    }
    Ok(specs)
}

pub(crate) fn archived_command_launchers(
    paths: &Paths,
    previous: &layout::StoreEntry,
    new_bare_paths: &[PathBuf],
) -> Result<(
    Vec<host_integration::LauncherSpec>,
    Vec<PathBuf>,
    Vec<PathBuf>,
)> {
    let name = &previous.manifest.plan.metadata.name;
    let short = layout::short_id(&previous.id);
    let specs = Vec::new();
    let mut removals = Vec::new();
    let mut bare_paths = Vec::new();
    if !previous.manifest.commands.is_empty() {
        for target in layout::launcher_commands(&previous.manifest) {
            let Some(command) = layout::command_name(&target) else {
                continue;
            };
            removals.push(layout::command_qualified_launcher(paths, &command, short));
            bare_paths.push(command_bare_path(
                paths,
                &previous.manifest.plan,
                &target,
                &command,
            ));
        }
    } else if previous.manifest.entry.is_some() {
        removals.push(layout::qualified_launcher(paths, name, short));
        bare_paths.push(layout::launcher_path(paths, &previous.manifest));
    }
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
        let owned =
            host_integration::launcher_owner_id(&body).is_some_and(|owner| owner == previous.id);
        if owned {
            removals.push(bare);
        }
    }
    let touched: Vec<PathBuf> = removals.clone();
    Ok((specs, removals, touched))
}

pub(crate) fn ensure_store_destination_absent(destination: &Path) -> Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(_) => bail!("store already exists: {}", destination.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", destination.display())),
    }
}

fn desktop_exec_paths(text: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for raw in text.lines() {
        let Some((key, value)) = raw.split_once('=') else {
            continue;
        };
        if key.trim() != "Exec" && key.trim() != "TryExec" {
            continue;
        }
        let value = value.trim();
        let path = if let Some(quote) = value.chars().next().filter(|ch| *ch == '\'' || *ch == '"')
        {
            let rest = &value[quote.len_utf8()..];
            rest.split(quote).next().unwrap_or(rest)
        } else {
            value.split_whitespace().next().unwrap_or("")
        };
        if path.starts_with('/') {
            paths.push(path.to_string());
        }
    }
    paths
}

fn referenced_command(plan: &StorePlan, candidates: &[String]) -> Option<String> {
    let mut referenced = Vec::new();
    for entry in &plan.entries {
        if entry.origin != PlanEntryOrigin::Package
            || !matches!(entry.kind, PlanEntryKind::File { .. })
        {
            continue;
        }
        let target = entry.target.to_ascii_lowercase();
        let paths = if target.ends_with(".service")
            || target.ends_with(".socket")
            || target.ends_with(".timer")
            || target.ends_with(".path")
            || target.ends_with(".mount")
            || target.ends_with(".target")
        {
            match fs::read_to_string(&entry.source) {
                Ok(text) => crate::archive_analysis::unit_exec_paths(&text),
                Err(_) => continue,
            }
        } else if target.ends_with(".desktop") {
            match fs::read_to_string(&entry.source) {
                Ok(text) => desktop_exec_paths(&text),
                Err(_) => continue,
            }
        } else {
            continue;
        };
        for reference in paths {
            let reference_name = Path::new(&reference)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            for candidate in candidates {
                let candidate_name = Path::new(candidate)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("");
                let host_match = plan
                    .entries
                    .iter()
                    .find(|item| item.target == *candidate)
                    .and_then(|item| item.host_path.as_deref())
                    .is_some_and(|host| host == reference);
                if reference == *candidate
                    || host_match
                    || (!reference_name.is_empty() && reference_name == candidate_name)
                {
                    referenced.push(candidate.clone());
                }
            }
        }
    }
    referenced.sort();
    referenced.dedup();
    if referenced.len() == 1 {
        referenced.pop()
    } else {
        None
    }
}

pub(crate) fn find_entry(plan: &StorePlan) -> Option<String> {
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
        if !crate::store::command_paths::is_command_path(&entry.target) {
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
    if candidates.len() == 1 {
        return candidates.pop();
    }
    if candidates.len() > 1 {
        if let Some(entry) = referenced_command(plan, &candidates) {
            return Some(entry);
        }
    }
    None
}

pub(crate) fn find_host_entry(plan: &StorePlan) -> Option<String> {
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

pub(crate) fn is_portalis_launcher(body: &[u8]) -> bool {
    let marker = b"# portalis-store-id=";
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::plan::{PackageMetadata, PlanEntry, PlanEntryOrigin, StorePlan};
    use std::collections::BTreeMap;

    #[test]
    fn privileged_elf_is_detected_from_store_path_when_manifest_source_is_empty() {
        let work = tempfile::tempdir().unwrap();
        let store = work.path().join("store");
        std::fs::create_dir_all(store.join("usr/bin")).unwrap();
        std::fs::copy(std::env::current_exe().unwrap(), store.join("usr/bin/app")).unwrap();
        let entry = PlanEntry {
            source: PathBuf::new(),
            target: "/usr/bin/app".into(),
            host_path: None,
            package: Some("app".into()),
            original_mode: Some(0o4755),
            original_capability: None,
            identity: None,
            mode: 0o755,
            kind: PlanEntryKind::File {
                sha256: "0".repeat(64),
            },
            origin: PlanEntryOrigin::Package,
        };
        let plan = StorePlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![entry],
            missing: Vec::new(),
            package_lifecycle: Vec::new(),
            owners: BTreeMap::new(),
            hardlinks: BTreeMap::new(),
        };
        assert!(target_is_elf(&plan, "/usr/bin/app", Some(&store)));
        assert!(!target_is_elf(&plan, "/usr/bin/app", None));
    }
}
