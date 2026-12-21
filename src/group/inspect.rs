//! Dynamic Application Group health derived from snapshots, manifests and checks.

use anyhow::Context;
use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};

use crate::paths::Paths;
use crate::store::layout;

use super::model::{self, Role, Snapshot};
use super::resolver::{self, MemberPlan};
use super::units;

#[derive(Debug)]
pub(crate) struct GroupHealth {
    pub(crate) group: String,
    pub(crate) generation: u64,
    pub(crate) main_software: String,
    pub(crate) status: String,
    pub(crate) startup_allowed: bool,
    pub(crate) missing_required: Vec<String>,
    pub(crate) missing_optional: Vec<String>,
    pub(crate) outdated: Vec<String>,
    pub(crate) conflicts: Vec<String>,
    pub(crate) unit_problems: Vec<String>,
}

fn runtime_state(paths: &Paths, group: &str) -> Option<(String, String, String)> {
    let path = paths
        .under_path(Path::new(crate::paths::GROUP_RUNTIME_DIR))
        .join(group)
        .join("state");
    let body = fs::read_to_string(path).ok()?;
    let mut phase = String::new();
    let mut bud = String::new();
    let mut members = String::new();
    for line in body.lines() {
        if let Some(value) = line.strip_prefix("phase=") {
            phase = value.to_string();
        } else if let Some(value) = line.strip_prefix("bud=") {
            bud = value.to_string();
        } else if line.starts_with("member ") {
            members.push_str(line);
            members.push('\n');
        }
    }
    Some((phase, bud, members))
}

/// Inspects every group on disk without changing anything.
pub(crate) fn inspect(paths: &Paths) -> Result<Vec<GroupHealth>> {
    let mut out = Vec::new();
    let root = model::app_groups_root(paths);
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(error) => return Err(error).with_context(|| format!("reading {}", root.display())),
    };
    let active = layout::list_active_entries(paths).unwrap_or_default();
    let current_boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    for entry in entries.flatten() {
        let group = entry.file_name().to_string_lossy().to_string();
        if !model::validate_group_name(&group) {
            continue;
        }
        let record = model::read_group_record(paths, &group);
        let Some(snapshot) = model::current_snapshot(paths, &group) else {
            out.push(GroupHealth {
                group: group.clone(),
                generation: 0,
                main_software: record.map(|r| r.main_software).unwrap_or_default(),
                status: "unreadable".into(),
                startup_allowed: false,
                missing_required: Vec::new(),
                missing_optional: Vec::new(),
                outdated: Vec::new(),
                conflicts: vec!["current snapshot is missing or unreadable".into()],
                unit_problems: Vec::new(),
            });
            continue;
        };
        let health = inspect_snapshot(
            paths,
            &group,
            record.map(|r| r.main_software),
            &snapshot,
            &active,
            &current_boot,
        );
        out.push(health);
    }
    Ok(out)
}

pub(crate) fn inspect_snapshot(
    paths: &Paths,
    group: &str,
    main_software: Option<String>,
    snapshot: &Snapshot,
    active: &[layout::StoreEntry],
    current_boot: &str,
) -> GroupHealth {
    let mut missing_required = Vec::new();
    let mut missing_optional = Vec::new();
    let mut outdated = Vec::new();
    let mut conflicts = Vec::new();
    let mut unit_problems = Vec::new();
    let mut present_entries: Vec<&layout::StoreEntry> = Vec::new();
    for member in &snapshot.members {
        let found = active
            .iter()
            .find(|entry| entry.manifest.plan.metadata.name == member.software);
        match found {
            None => {
                if member.required {
                    missing_required.push(member.software.clone());
                } else {
                    missing_optional.push(member.software.clone());
                }
            }
            Some(entry) => {
                let fingerprint = model::manifest_fingerprint(&entry.manifest);
                if member.missing
                    || entry.id != member.store_id
                    || fingerprint != member.manifest_fingerprint
                {
                    outdated.push(member.software.clone());
                } else {
                    present_entries.push(entry);
                }
            }
        }
    }
    if !missing_required.is_empty() || !outdated.is_empty() {
        // required members (or members whose manifest changed) block startup
        conflicts.extend(
            outdated
                .iter()
                .map(|name| format!("{name}: manifest changed since snapshot")),
        );
    }
    let plans: Vec<MemberPlan<'_>> = present_entries
        .iter()
        .map(|entry| MemberPlan {
            software: entry.manifest.plan.metadata.name.as_str(),
            plan: &entry.manifest.plan,
        })
        .collect();
    for conflict in resolver::conflicts(&plans) {
        conflicts.push(format!("{}: {}", conflict.path, conflict.reason));
    }
    for member in &snapshot.members {
        if member.missing {
            continue;
        }
        for unit in &member.units {
            if let Err(error) = units::check_unit_slot(paths, group, unit) {
                unit_problems.push(format!("{unit}: {error:#}"));
            }
        }
    }
    if model::group_var_dir(paths, group)
        .symlink_metadata()
        .is_err()
    {
        conflicts.push("group /var directory is missing".into());
    }
    if let Some((phase, bud, body)) = runtime_state(paths, group) {
        if !current_boot.is_empty() && !bud.is_empty() && bud != current_boot {
            unit_problems.push(format!(
                "runtime state belongs to another boot ({bud}) and should not exist after reboot"
            ));
        }
        if phase == "active" && body.is_empty() {
            unit_problems.push("runtime state reports active without members".into());
        }
    }
    let startup_allowed = missing_required.is_empty()
        && outdated.is_empty()
        && conflicts.is_empty()
        && unit_problems.is_empty()
        && model::group_var_dir(paths, group).is_dir();
    let status = if !conflicts.is_empty() || !unit_problems.is_empty() {
        "conflicted".to_string()
    } else if startup_allowed {
        "active".to_string()
    } else if !missing_required.is_empty() {
        "inactive (missing required)".to_string()
    } else if !outdated.is_empty() {
        "inactive (outdated members)".to_string()
    } else {
        "inactive".to_string()
    };
    GroupHealth {
        group: group.to_string(),
        generation: snapshot.generation,
        main_software: main_software.unwrap_or_default(),
        status,
        startup_allowed,
        missing_required,
        missing_optional,
        outdated,
        conflicts,
        unit_problems,
    }
}

impl GroupHealth {
    pub(crate) fn summary(&self) -> String {
        let mut parts = vec![format!("gen={} status={}", self.generation, self.status)];
        if !self.missing_required.is_empty() {
            parts.push(format!(
                "missing_required=[{}]",
                self.missing_required.join(",")
            ));
        }
        if !self.missing_optional.is_empty() {
            parts.push(format!(
                "missing_optional=[{}]",
                self.missing_optional.join(",")
            ));
        }
        if !self.outdated.is_empty() {
            parts.push(format!("outdated=[{}]", self.outdated.join(",")));
        }
        parts.join(" ")
    }
}

pub(crate) fn role_label(role: Role) -> &'static str {
    role.as_str()
}

/// Deep read-only integrity diagnostics for every group on disk.
///
/// Snapshot state (metadata, pointers, members) and runtime state (`/run`
/// state file, broker process, mounts) are reported separately. A problem in
/// one group never stops other groups or stores from being checked.
pub(crate) fn integrity_problems(paths: &Paths) -> Vec<String> {
    let mut out = Vec::new();
    let entries = match fs::read_dir(model::app_groups_root(paths)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return out,
        Err(error) => {
            out.push(format!(
                "application group directory is unreadable: {error}"
            ));
            return out;
        }
    };
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let mut groups: Vec<String> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str().map(|s| s.to_string()))
        .filter(|name| model::validate_group_name(name))
        .collect();
    groups.sort();
    for group in groups {
        let label = format!("group {group}");
        if model::read_group_record(paths, &group).is_none() {
            out.push(format!("{label}: group.json is missing or unreadable"));
        }
        let current = match model::read_current(paths, &group) {
            Some(value) => value,
            None => {
                out.push(format!("{label}: current pointer is missing or invalid"));
                // keep checking the rest of the group (var/runtime)
                check_group_aux(paths, &group, &label, &boot, &mut out);
                continue;
            }
        };
        let (generation, pointer_sha) = current;
        match model::read_snapshot(paths, &group, generation) {
            Err(error) => out.push(format!(
                "{label}: snapshot generation {generation} is unreadable: {error:#}"
            )),
            Ok(snapshot) => {
                if snapshot.schema != crate::group::model::SNAPSHOT_SCHEMA {
                    out.push(format!(
                        "{label}: snapshot {generation} has unsupported schema {}",
                        snapshot.schema
                    ));
                }
                if snapshot.group != group {
                    out.push(format!(
                        "{label}: snapshot {generation} names group {}",
                        snapshot.group
                    ));
                }
                let computed = snapshot.compute_content_sha();
                if computed != snapshot.content_sha256 {
                    out.push(format!(
                        "{label}: snapshot {generation} content hash does not match its members"
                    ));
                }
                if !pointer_sha.is_empty() && pointer_sha != snapshot.content_sha256 {
                    out.push(format!(
                        "{label}: current pointer hash does not match snapshot {generation}"
                    ));
                }
                for member in &snapshot.members {
                    check_snapshot_member(paths, &group, &label, generation, member, &mut out);
                }
            }
        }
        // kept generations must still parse
        let mut others: Vec<u64> = match fs::read_dir(model::snapshots_dir(paths, &group)) {
            Ok(dir) => dir
                .flatten()
                .filter_map(|entry| entry.file_name().to_str().and_then(|n| n.parse().ok()))
                .collect(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => {
                out.push(format!(
                    "{group}: snapshots directory is unreadable: {error}"
                ));
                Vec::new()
            }
        };
        others.sort_unstable();
        for generation in others {
            if let Err(error) = model::read_snapshot(paths, &group, generation) {
                out.push(format!(
                    "{label}: retained snapshot generation {generation} is corrupt: {error:#}"
                ));
            }
        }
        check_group_aux(paths, &group, &label, &boot, &mut out);
    }
    out
}

fn check_snapshot_member(
    paths: &Paths,
    group: &str,
    label: &str,
    generation: u64,
    member: &super::model::SnapshotMember,
    out: &mut Vec<String>,
) {
    if member.missing {
        if member.required {
            out.push(format!(
                "{label}: snapshot {generation} required member {} is missing",
                member.software
            ));
        }
        return;
    }
    if member.store_id.is_empty() || member.directory.is_empty() {
        out.push(format!(
            "{label}: snapshot {generation} member {} has no store reference",
            member.software
        ));
        return;
    }
    let root = paths
        .under_path(Path::new("/portalis/stores"))
        .join(&member.software)
        .join(&member.directory);
    let manifest = match layout::read_manifest_file(&root.join("manifest.json")) {
        Ok(manifest) => manifest,
        Err(error) => {
            out.push(format!(
                "{label}: snapshot {generation} member {} store {} is missing or unreadable: {error:#}",
                member.software, member.store_id
            ));
            return;
        }
    };
    if manifest.id != member.store_id {
        out.push(format!(
            "{label}: snapshot {generation} member {} references store {} but found {}",
            member.software, member.store_id, manifest.id
        ));
        return;
    }
    if manifest.plan.metadata.name != member.software {
        out.push(format!(
            "{label}: snapshot {generation} member {} names mismatched store {}",
            member.software, manifest.plan.metadata.name
        ));
    }
    let fingerprint = model::manifest_fingerprint(&manifest);
    if fingerprint != member.manifest_fingerprint {
        out.push(format!(
            "{label}: snapshot {generation} member {} manifest fingerprint changed",
            member.software
        ));
    }
    let entry = layout::StoreEntry {
        id: manifest.id.clone(),
        manifest,
        path: root,
        archived: false,
    };
    for unit in &member.units {
        if let Err(error) = units::check_unit_slot(paths, group, unit) {
            out.push(format!(
                "{label}: snapshot {generation} unit {unit}: {error:#}"
            ));
        }
        let expected = match units::read_unit_from_store(&entry, unit)
            .and_then(|text| units::expected_member_unit(group, unit, &text))
        {
            Ok(value) => value,
            Err(error) => {
                out.push(format!(
                    "{label}: snapshot {generation} unit {unit} source is unreadable: {error:#}"
                ));
                continue;
            }
        };
        let (expected_body, expected_script) = expected;
        let unit_path = paths.under_path(Path::new(&format!("{}/{}", units::UNIT_DIR, unit)));
        match fs::read_to_string(&unit_path) {
            Ok(actual) if actual == expected_body => {}
            Ok(_) => out.push(format!(
                "{label}: group unit {unit} content differs from the expected integration"
            )),
            Err(_) => out.push(format!("{label}: group unit {unit} is missing")),
        }
        let launcher = units::member_launcher_logical(group, unit);
        match fs::read_to_string(paths.under_path(Path::new(&launcher))) {
            Ok(actual) if actual == expected_script => {}
            Ok(_) => out.push(format!(
                "{label}: group launcher for unit {unit} differs from the expected launcher"
            )),
            Err(_) => out.push(format!(
                "{label}: group launcher for unit {unit} is missing"
            )),
        }
    }
}

fn check_group_aux(paths: &Paths, group: &str, label: &str, boot: &str, out: &mut Vec<String>) {
    // group /var
    let var = model::group_var_dir(paths, group);
    match fs::symlink_metadata(&var) {
        Err(_) => out.push(format!("{label}: group /var directory is missing")),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            out.push(format!("{label}: group /var is not a real directory"))
        }
        Ok(meta) => {
            if std::os::unix::fs::MetadataExt::uid(&meta) != 0 {
                out.push(format!("{label}: group /var is not owned by root"));
            }
        }
    }
    // runtime state vs broker process
    let state_file = paths
        .under_path(Path::new(crate::paths::GROUP_RUNTIME_DIR))
        .join(group)
        .join("state");
    if let Ok(body) = fs::read_to_string(&state_file) {
        let mut phase = String::new();
        let mut bud = String::new();
        let mut pid = 0i32;
        let mut starttime = String::new();
        for line in body.lines() {
            if let Some(v) = line.strip_prefix("phase=") {
                phase = v.into();
            } else if let Some(v) = line.strip_prefix("bud=") {
                bud = v.into();
            } else if let Some(v) = line.strip_prefix("pid=") {
                pid = v.parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("starttime=") {
                starttime = v.into();
            }
        }
        if !boot.is_empty() && !bud.is_empty() && bud != boot {
            out.push(format!(
                "{label}: runtime state belongs to another boot (bud={bud})"
            ));
        }
        if pid > 0 && !proc_identity_alive(pid, &starttime) {
            out.push(format!(
                "{label}: stale runtime state: broker pid {pid} is not running (phase={phase})"
            ));
        }
    }
    // residual host-visible mounts for this group runtime
    if let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") {
        let needle = format!("{}/{group}", crate::paths::GROUP_RUNTIME_DIR);
        for line in mountinfo.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields
                .get(4)
                .is_some_and(|target| target.starts_with(&needle))
            {
                out.push(format!("{label}: residual host mount at {}", fields[4]));
            }
        }
    }
}

fn proc_identity_alive(pid: i32, starttime: &str) -> bool {
    let Ok(body) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(close) = body.rfind(')') else {
        return false;
    };
    let Some(rest) = body.get(close + 2..) else {
        return false;
    };
    rest.split_whitespace()
        .nth(19)
        .map(|s| s == starttime)
        .unwrap_or(false)
}

/// Removes only Portalis-owned leftovers: stale temp files and dead overlay
/// work directories inside `/portalis/app_groups`. Never touches snapshot,
/// pointer or group /var content, and ignores symlinks and foreign owners.
pub(crate) fn recover(paths: &Paths) -> Result<usize> {
    let mut cleaned = 0usize;
    let root = model::app_groups_root(paths);
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(_) => return Ok(0),
    };
    let euid = unsafe { libc::geteuid() };
    for entry in entries.flatten() {
        let Some(group) = entry.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        if !model::validate_group_name(&group) {
            continue;
        }
        let group_dir = entry.path();
        let Ok(meta) = fs::symlink_metadata(&group_dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if euid == 0 && std::os::unix::fs::MetadataExt::uid(&meta) != 0 {
            continue;
        }
        // stale temp files directly below the group dir and snapshot dirs
        let mut dirs = vec![group_dir.clone(), model::snapshots_dir(paths, &group)];
        if let Ok(snapshots) = fs::read_dir(model::snapshots_dir(paths, &group)) {
            for snapshot in snapshots.flatten() {
                if snapshot.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    dirs.push(snapshot.path());
                }
            }
        }
        for dir in dirs {
            let Ok(items) = fs::read_dir(&dir) else {
                continue;
            };
            for item in items.flatten() {
                let name = item.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                let path = item.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if euid == 0 && std::os::unix::fs::MetadataExt::uid(&meta) != 0 {
                    continue;
                }
                let is_temp = name.starts_with('.') && name.contains(".tmp.");
                if is_temp && meta.is_file() && fs::remove_file(&path).is_ok() {
                    cleaned += 1;
                }
                if let Some(pid_text) = name.strip_prefix(".var-work-") {
                    if meta.is_dir()
                        && pid_text.parse::<u32>().is_ok()
                        && !PathBuf::from(format!("/proc/{pid_text}")).exists()
                        && fs::remove_dir_all(&path).is_ok()
                    {
                        cleaned += 1;
                    }
                }
            }
        }
    }
    Ok(cleaned)
}

#[cfg(test)]
mod tests;
