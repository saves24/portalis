//! Host systemd integration for Application Groups (separate from store ownership).

use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::paths::Paths;
use crate::store::layout::StoreEntry;
use crate::store::plan::PlanEntryKind;
use crate::util;

use super::model;

pub(crate) const UNIT_DIR: &str = "/usr/local/lib/systemd/system";
pub(crate) const PSTRATUM_RUNTIME: &str = crate::paths::RUNTIME_PSTRATUM;
pub(crate) const MARKER_PREFIX: &str = "# portalis-group-unit=";
const MAX_UNIT: u64 = 512 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Owner {
    Group { group: String, name: String },
    Store(String),
    Foreign,
}

fn marker_line(group: &str, name: &str) -> String {
    format!("{MARKER_PREFIX}{group}:{name}\n")
}

/// Reads the first lines of an existing file and classifies its owner.
pub(crate) fn existing_owner(path: &Path) -> Option<Owner> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Some(Owner::Foreign);
    }
    let body = fs::read(path).ok()?;
    owner_of_body(&body)
}

pub(crate) fn owner_of_body(body: &[u8]) -> Option<Owner> {
    let text = String::from_utf8_lossy(&body[..body.len().min(8192)]);
    for line in text.lines().take(8) {
        if let Some(rest) = line.strip_prefix(MARKER_PREFIX) {
            if let Some((group, name)) = rest.trim().split_once(':') {
                return Some(Owner::Group {
                    group: group.to_string(),
                    name: name.to_string(),
                });
            }
        }
        if let Some(id) = line.strip_prefix("# portalis-store-id=") {
            return Some(Owner::Store(id.trim().to_string()));
        }
    }
    Some(Owner::Foreign)
}

pub(crate) fn broker_unit_name(group: &str) -> String {
    format!("portalis-group-{group}.service")
}

pub(crate) fn member_launcher_logical(group: &str, unit: &str) -> String {
    format!("{}/{}/{}", crate::paths::GROUP_LAUNCHER_ROOT, group, unit)
}

fn shell_quote_if_needed(value: &str) -> String {
    if !value.is_empty()
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_-./:@+".contains(character))
    {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

pub(crate) fn group_launcher_script(group: &str, unit: &str, target: &str) -> String {
    let group = shell_quote_if_needed(group);
    let unit = shell_quote_if_needed(unit);
    let target = shell_quote_if_needed(target);
    format!(
        "#!/bin/sh\n# moirse group launcher for unit {unit} in group {group}\n{MARKER_PREFIX}{group}:{unit}\nset -eu\nexec {PSTRATUM_RUNTIME} join {group} {unit} {target} \"$@\"\n"
    )
}

pub(crate) fn broker_unit_body(group: &str) -> String {
    format!(
        "{MARKER_PREFIX}{group}:broker\n[Unit]\nDescription=Portalis Application Group {group} runtime\nRefuseManualStop=yes\nAfter=local-fs.target\n[Service]\nType=notify\nNotifyAccess=main\nExecStart={PSTRATUM_RUNTIME} broker {group}\nTimeoutStopSec=15\nRestart=no\n[Install]\nWantedBy=multi-user.target\n"
    )
}

/// Checks that a unit slot belongs to this group or is free.
pub(crate) fn check_unit_slot(paths: &Paths, group: &str, unit: &str) -> Result<()> {
    check_unit_slot_with(paths, group, unit, &BTreeSet::new())
}

/// Like [`check_unit_slot`], but store-owned units of the group's own
/// member stores may be taken over by the group integration.
pub(crate) fn check_unit_slot_with(
    paths: &Paths,
    group: &str,
    unit: &str,
    member_stores: &BTreeSet<String>,
) -> Result<()> {
    let path = paths.under_path(&PathBuf::from(UNIT_DIR).join(unit));
    let owner = match existing_owner(&path) {
        None => None,
        Some(Owner::Foreign) => {
            // store integration can own a unit as a symlink into the
            // store root (no marker in the body); ownership is then
            // recorded in the store manifest.
            store_unit_owner(paths, unit).map(Owner::Store)
        }
        Some(other) => Some(other),
    };
    match owner {
        None => Ok(()),
        Some(Owner::Group { group: owner, .. }) if owner == group => Ok(()),
        Some(Owner::Group { group: owner, .. }) => {
            bail!("unit {unit} is already owned by application group {owner}")
        }
        Some(Owner::Store(id)) if member_stores.contains(&id) => Ok(()),
        Some(Owner::Store(id)) => {
            bail!("unit {unit} is owned by store integration {id}")
        }
        Some(Owner::Foreign) => {
            bail!("unit {unit} exists on the host and is not owned by Portalis")
        }
    }
}

/// Looks up which store manifest records this unit as host integration.
fn store_unit_owner(paths: &Paths, unit: &str) -> Option<String> {
    let logical = format!("{UNIT_DIR}/{unit}");
    let entries = crate::store::layout::list_entries(paths).ok()?;
    entries
        .into_iter()
        .find(|entry| {
            entry
                .manifest
                .host_integration
                .iter()
                .any(|item| item.path == logical)
        })
        .map(|entry| entry.manifest.id)
}

/// Ensures the per-group broker unit exists with the expected content.
pub(crate) fn ensure_broker_unit(paths: &Paths, group: &str) -> Result<bool> {
    let name = broker_unit_name(group);
    let dir = paths.under_path(Path::new(UNIT_DIR));
    model::ensure_real_directory(&dir, 0o755)?;
    let path = dir.join(&name);
    let body = broker_unit_body(group);
    if let Some(owner) = existing_owner(&path) {
        match &owner {
            Owner::Group {
                group: owner,
                name: owner_name,
            } if owner == group && owner_name == "broker" => {
                if fs::read(&path)
                    .map(|current| current == body.as_bytes())
                    .unwrap_or(false)
                {
                    return Ok(false);
                }
            }
            _ => bail!("broker unit {name} is owned by another owner: {owner:?}"),
        }
    }
    model::write_atomic(&path, body.as_bytes(), 0o644)?;
    Ok(true)
}

/// Reads a unit body from a store root, finding its source through plan entries.
pub(crate) fn read_unit_from_store(entry: &StoreEntry, unit: &str) -> Result<String> {
    let suffix = format!("/systemd/system/{unit}");
    let mut chosen: Option<&str> = None;
    for plan_entry in &entry.manifest.plan.entries {
        if plan_entry.target.ends_with(&suffix)
            && matches!(plan_entry.kind, PlanEntryKind::File { .. })
        {
            chosen = Some(plan_entry.target.as_str());
            break;
        }
    }
    let Some(target) = chosen else {
        bail!(
            "unit {unit} is not shipped as a regular file by store {}",
            entry.id
        );
    };
    let path = entry.path.join(target.trim_start_matches('/'));
    let meta = fs::symlink_metadata(&path)
        .with_context(|| format!("inspecting unit {} in {}", unit, entry.path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "unit {unit} in {} is not a regular file",
            entry.path.display()
        );
    }
    if meta.len() > MAX_UNIT {
        bail!("unit {unit} is too large");
    }
    fs::read_to_string(&path).with_context(|| format!("reading unit {}", path.display()))
}

/// Extracts ExecStart command paths from a unit body.
pub(crate) fn exec_start_commands(text: &str) -> Result<Vec<String>> {
    let mut section = String::new();
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(|c| c == '[' || c == ']').to_string();
            continue;
        }
        if section != "Service" {
            continue;
        }
        let Some(value) = line.strip_prefix("ExecStart=") else {
            continue;
        };
        let value = value.trim_start_matches(['-', '@', ':', '+', '!']);
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        let command = if let Some(rest) = value.strip_prefix('"') {
            rest.split('"').next().unwrap_or("").to_string()
        } else {
            value.split_whitespace().next().unwrap_or("").to_string()
        };
        if !command.starts_with('/') {
            bail!("ExecStart command is not an absolute path: {command}");
        }
        out.push(command);
    }
    if out.is_empty() {
        bail!("unit has no ExecStart command");
    }
    Ok(out)
}

/// Rewrites a unit so it starts through the group launcher for `unit`.
pub(crate) fn rewrite_unit(group: &str, unit: &str, text: &str, launcher: &str) -> Result<String> {
    let commands = exec_start_commands(text)?;
    let target = commands[0].clone();
    for command in &commands {
        if command != &target {
            bail!(
                "unit {unit} has multiple different ExecStart commands; refusing group integration"
            );
        }
    }
    let wants = format!("Wants={}", broker_unit_name(group));
    let after = format!("After={}", broker_unit_name(group));
    let mut out = String::new();
    out.push_str(&marker_line(group, unit));
    let mut section = String::new();
    let mut has_unit_section = false;
    let mut unit_inserted = false;
    let mut pending_section_lines: Vec<String> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            if section == "Unit" && !unit_inserted {
                if !text.contains("Wants=portalis-group-") {
                    pending_section_lines.push(wants.clone());
                }
                if !text.contains("After=portalis-group-") {
                    pending_section_lines.push(after.clone());
                }
                for extra in pending_section_lines.drain(..) {
                    out.push_str(&extra);
                    out.push('\n');
                }
                unit_inserted = true;
            }
            section = line.trim_matches(|c| c == '[' || c == ']').to_string();
            if section == "Unit" {
                has_unit_section = true;
            }
            out.push_str(raw);
            out.push('\n');
            continue;
        }
        if section == "Service" && line.starts_with("ExecStart=") {
            let value = line.trim_start_matches(['-', '@', ':', '+', '!']);
            let _ = value;
            let raw_after_eq = raw.trim_start().strip_prefix("ExecStart=").unwrap_or("");
            let flags_len = raw_after_eq.len()
                - raw_after_eq
                    .trim_start_matches(['-', '@', ':', '+', '!'])
                    .len();
            let flags = &raw_after_eq[..flags_len];
            let rest = raw_after_eq[flags_len..].trim();
            let args = if let Some(stripped) = rest.strip_prefix('"') {
                stripped.split_once('"').map(|(_, tail)| tail).unwrap_or("")
            } else {
                rest.split_once(char::is_whitespace)
                    .map(|(_, tail)| tail)
                    .unwrap_or("")
            };
            let line_out = if args.trim().is_empty() {
                format!("ExecStart={flags}{launcher}")
            } else {
                format!("ExecStart={flags}{launcher} {}", args.trim())
            };
            out.push_str(&line_out);
            out.push('\n');
            continue;
        }
        out.push_str(raw);
        out.push('\n');
    }
    if !has_unit_section {
        let header = format!("[Unit]\n{wants}\n{after}\n");
        let marker_end = out.find('\n').map(|i| i + 1).unwrap_or(0);
        out.insert_str(marker_end, &header);
    } else if !unit_inserted {
        if !text.contains("Wants=portalis-group-") {
            out.push_str(&wants);
            out.push('\n');
        }
        if !text.contains("After=portalis-group-") {
            out.push_str(&after);
            out.push('\n');
        }
    }
    Ok(out)
}

/// Installs (or refreshes) one member unit and its launcher for the group.
/// Returns true when something was written.
/// Derives the expected host unit body and group launcher script for one member.
pub(crate) fn expected_member_unit(
    group: &str,
    unit: &str,
    unit_text: &str,
) -> Result<(String, String)> {
    let launcher = member_launcher_logical(group, unit);
    let unit_body = rewrite_unit(group, unit, unit_text, &launcher)?;
    let command = exec_start_commands(unit_text)?[0].clone();
    let script = group_launcher_script(group, unit, &command);
    Ok((unit_body, script))
}

pub(crate) fn install_member_unit(
    paths: &Paths,
    group: &str,
    unit: &str,
    unit_text: &str,
    member_stores: &BTreeSet<String>,
) -> Result<bool> {
    check_unit_slot_with(paths, group, unit, member_stores)?;
    let launcher = member_launcher_logical(group, unit);
    let (unit_body, script) = expected_member_unit(group, unit, unit_text)?;
    let launcher_path = paths.under_path(Path::new(&launcher));
    let unit_path = paths.under_path(&PathBuf::from(UNIT_DIR).join(unit));
    model::ensure_real_directory(&paths.under_path(Path::new(UNIT_DIR)), 0o755)?;
    let mut changed = false;
    if let Some(parent) = launcher_path.parent() {
        model::ensure_real_directory(parent, 0o755)?;
    }
    if fs::read(&launcher_path)
        .map(|b| b != script.as_bytes())
        .unwrap_or(true)
    {
        model::write_atomic(&launcher_path, script.as_bytes(), 0o755)?;
        changed = true;
    }
    if fs::read(&unit_path)
        .map(|b| b != unit_body.as_bytes())
        .unwrap_or(true)
    {
        model::write_atomic(&unit_path, unit_body.as_bytes(), 0o644)?;
        changed = true;
    }
    Ok(changed)
}

/// Removes a group-owned member unit and launcher when the member is missing.
pub(crate) fn release_member_unit(paths: &Paths, group: &str, unit: &str) -> Result<bool> {
    let mut changed = false;
    let unit_path = paths.under_path(&PathBuf::from(UNIT_DIR).join(unit));
    if let Some(Owner::Group { group: owner, .. }) = existing_owner(&unit_path) {
        if owner == group {
            fs::remove_file(&unit_path)
                .with_context(|| format!("removing {}", unit_path.display()))?;
            changed = true;
        }
    }
    let launcher_path = paths.under_path(Path::new(&member_launcher_logical(group, unit)));
    if launcher_path.exists() {
        fs::remove_file(&launcher_path).ok();
        changed = true;
    }
    Ok(changed)
}

/// Releases every group-owned member unit not in `keep`.
pub(crate) fn release_units_not_in(
    paths: &Paths,
    group: &str,
    keep: &BTreeSet<String>,
) -> Result<bool> {
    let dir = paths.under_path(Path::new(UNIT_DIR));
    let mut changed = false;
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(_) => return Ok(false),
    };
    let mut to_remove = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if let Some(Owner::Group { group: owner, name }) = existing_owner(&path) {
            if owner == group && name != "broker" && !keep.contains(&name) {
                to_remove.push((name, path));
            }
        }
    }
    for (name, path) in to_remove {
        fs::remove_file(&path).ok();
        let launcher_path = paths.under_path(Path::new(&member_launcher_logical(group, &name)));
        fs::remove_file(&launcher_path).ok();
        changed = true;
    }
    Ok(changed)
}

/// Runs `systemctl daemon-reload` on a real host root.
pub(crate) fn reload_systemd(paths: &Paths) {
    if paths.root != Path::new("/") {
        return;
    }
    let Some(systemctl) = util::trusted_program("systemctl") else {
        return;
    };
    let _ = std::process::Command::new(systemctl)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .args(["daemon-reload"])
        .output();
}

#[cfg(test)]
mod takeover_tests;
#[cfg(test)]
mod tests;
/// True when a store's host unit has been taken over by its Application
/// Group integration and the group snapshot still references that store
/// and unit. Used by store verification to accept the group-owned file.
pub(crate) fn store_unit_takeover(paths: &Paths, store_id: &str, logical: &str) -> bool {
    let Some(unit) = logical.strip_prefix(&format!("{UNIT_DIR}/")) else {
        return false;
    };
    if unit.contains('/') || !unit.ends_with(".service") {
        return false;
    }
    let path = paths.under_path(Path::new(logical));
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    let Ok(body) = fs::read_to_string(&path) else {
        return false;
    };
    let Some(first) = body.lines().next() else {
        return false;
    };
    let Some(rest) = first.strip_prefix(MARKER_PREFIX) else {
        return false;
    };
    let Some((group, name)) = rest.split_once(':') else {
        return false;
    };
    if name != unit {
        return false;
    }
    let root = model::app_groups_root(paths).join(group).join("snapshots");
    let Ok(entries) = fs::read_dir(&root) else {
        return false;
    };
    for entry in entries.flatten() {
        let snapshot_path = entry.path().join("snapshot.json");
        let Ok(snapshot) = model::read_json::<super::model::Snapshot>(&snapshot_path) else {
            continue;
        };
        if snapshot.members.iter().any(|member| {
            member.store_id == store_id
                && !member.missing
                && member.units.iter().any(|item| item == unit)
        }) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod expected_tests;
