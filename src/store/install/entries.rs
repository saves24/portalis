use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

use super::super::plan::{PlanEntryKind, PlanEntryOrigin, StorePlan};
use crate::paths::Paths;

pub(crate) fn logical_path(paths: &Paths, path: &Path) -> String {
    paths.logical_path(path)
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
            || !crate::store::command_paths::is_command_entry(
                &entry.kind,
                entry.mode,
                &entry.target,
            )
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

pub(crate) fn is_portalis_launcher(body: &[u8]) -> bool {
    let marker = b"# portalis-store-id=";
    body.split(|byte| *byte == b'\n')
        .any(|line| line.starts_with(marker))
        || body.starts_with(b"#!/bin/sh\n# moirse launcher for ")
}
