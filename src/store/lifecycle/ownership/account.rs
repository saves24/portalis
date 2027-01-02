//! Ownership database lookup and stage ownership application.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

pub(crate) fn add_bind(args: &mut Vec<String>, source: &Path, target: &str, read_only: bool) {
    crate::util::bwrap::dir(args, target.to_string());
    let source = source.to_string_lossy().to_string();
    if read_only {
        crate::util::bwrap::ro_bind(args, source, target.to_string());
    } else {
        crate::util::bwrap::bind(args, source, target.to_string());
    }
}

pub(crate) fn identity_database(
    stage_root: &Path,
    target: &str,
    host_path: &str,
) -> Result<String> {
    let stage = crate::store::store_text::read_store_text(stage_root, target)?.unwrap_or_default();
    let host = fs::read_to_string(host_path).unwrap_or_default();
    match (stage.trim().is_empty(), host.trim().is_empty()) {
        (true, _) => Ok(host),
        (false, true) => Ok(stage),
        (false, false) => Ok(format!("{stage}\n{host}")),
    }
}

pub(crate) fn lookup_id(entries: &str, name: &str, id_index: usize) -> Option<u32> {
    if let Ok(value) = name.parse::<u32>() {
        return Some(value);
    }
    for line in entries.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.first().copied() == Some(name) {
            return fields.get(id_index).and_then(|value| value.parse().ok());
        }
    }
    None
}

pub(crate) fn resolve_ownership(
    action: &str,
    spec: &str,
    passwd: &str,
    group: &str,
) -> Result<(Option<u32>, Option<u32>)> {
    if action == "g" {
        let gid = lookup_id(group, spec, 2)
            .ok_or_else(|| anyhow::anyhow!("package script referenced unknown group {spec}"))?;
        return Ok((None, Some(gid)));
    }
    let (owner_spec, group_spec) = match spec.split_once(':') {
        Some((owner, group)) => (owner, Some(group)),
        None => (spec, None),
    };
    let owner_entry = if owner_spec.is_empty() {
        None
    } else {
        let uid = lookup_id(passwd, owner_spec, 2).ok_or_else(|| {
            anyhow::anyhow!("package script referenced unknown user {owner_spec}")
        })?;
        let primary_gid = lookup_id(passwd, owner_spec, 3);
        Some((uid, primary_gid))
    };
    let uid = owner_entry.map(|(uid, _)| uid);
    let gid = match group_spec {
        Some("") => owner_entry.and_then(|(_, gid)| gid),
        Some(name) => Some(
            lookup_id(group, name, 2)
                .ok_or_else(|| anyhow::anyhow!("package script referenced unknown group {name}"))?,
        ),
        None => None,
    };
    if uid.is_none() && gid.is_none() {
        anyhow::bail!("package script requested an empty chown specification");
    }
    Ok((uid, gid))
}

pub(crate) fn apply_ownership(
    path: &Path,
    uid: Option<u32>,
    gid: Option<u32>,
    recursive: bool,
) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    let apply = |target: &Path| -> Result<()> {
        std::os::unix::fs::lchown(target, uid, gid)
            .with_context(|| format!("setting ownership on {}", target.display()))
    };
    apply(path)?;
    if recursive && metadata.is_dir() && !metadata.file_type().is_symlink() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            apply_ownership(&entry.path(), uid, gid, true)?;
        }
    }
    Ok(())
}

/// Applies chown/chgrp records emitted by the lifecycle shims to the stage
/// root best-effort. Invalid records and failed lookups only warn; install
/// success does not depend on any individual ownership update.
pub(crate) fn apply_recorded_ownership(stage_root: &Path, lines: &[&str]) {
    if lines.is_empty() {
        return;
    }
    let passwd = match identity_database(stage_root, "etc/passwd", "/etc/passwd") {
        Ok(passwd) => passwd,
        Err(error) => {
            crate::util::warn(format_args!(
                "reading the lifecycle passwd database failed: {error}; skipping recorded ownership changes"
            ));
            return;
        }
    };
    let group = match identity_database(stage_root, "etc/group", "/etc/group") {
        Ok(group) => group,
        Err(error) => {
            crate::util::warn(format_args!(
                "reading the lifecycle group database failed: {error}; skipping recorded ownership changes"
            ));
            return;
        }
    };
    for line in lines {
        apply_ownership_line(stage_root, line, &passwd, &group);
    }
}

fn apply_ownership_line(stage_root: &Path, line: &str, passwd: &str, group: &str) {
    let mut parts = line.splitn(5, '\t');
    let kind = parts.next().unwrap_or("");
    let action = parts.next().unwrap_or("");
    let recursive = parts.next() == Some("1");
    let spec = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if kind != "ownership" || (action != "u" && action != "g") {
        crate::util::warn(format_args!(
            "invalid lifecycle ownership log line {line:?}; skipping"
        ));
        return;
    }
    if target.is_empty()
        || !target.starts_with('/')
        || target.chars().any(char::is_control)
        || target.split('/').any(|part| part == "..")
    {
        crate::util::warn(format_args!(
            "package script requested an invalid chown path {target:?}; skipping"
        ));
        return;
    }
    let destination = stage_root.join(target.trim_start_matches('/'));
    if fs::symlink_metadata(&destination).is_err() {
        return;
    }
    if let Err(error) = super::ensure_stage_parent_confined(stage_root, &destination) {
        crate::util::warn(format_args!(
            "ensuring stage parent confinement for {} failed: {error}; skipping",
            destination.display()
        ));
        return;
    }
    let (uid, gid) = match resolve_ownership(action, spec, passwd, group) {
        Ok(identity) => identity,
        Err(error) => {
            crate::util::warn(format_args!(
                "resolving ownership {action}:{spec} failed: {error}; skipping"
            ));
            return;
        }
    };
    if let Err(error) = apply_ownership(&destination, uid, gid, recursive) {
        crate::util::warn(format_args!(
            "applying ownership to {} failed: {error}; skipping",
            destination.display()
        ));
    }
}
