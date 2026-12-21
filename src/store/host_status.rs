//! Shared host-integration status used by listings and doctor checks.

use super::host_integration;
use super::layout::StoreEntry;
use super::systemd;
use crate::paths::Paths;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HostStatus {
    Unknown,
    None,
    Active,
    Pending(Vec<String>),
    Failed(Vec<String>),
    Unsupported(Vec<String>),
}

impl HostStatus {
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::None => "none",
            Self::Active => "active",
            Self::Pending(_) => "pending",
            Self::Failed(_) => "failed",
            Self::Unsupported(_) => "unsupported",
        }
    }
}

fn missing_integration_targets(paths: &Paths, entry: &StoreEntry) -> Vec<String> {
    let Some(capability) = entry.manifest.runtime_capability.as_ref() else {
        return Vec::new();
    };
    let integrated = |prefix: &str| -> Vec<&str> {
        entry
            .manifest
            .host_integration
            .iter()
            .filter_map(|item| item.path.strip_prefix(prefix))
            .collect()
    };
    let mut missing = Vec::new();
    for (prefix, items, belongs) in [
        (
            "/usr/local/lib/systemd/system/",
            capability.services.iter().collect::<Vec<_>>(),
            true,
        ),
        (
            "/usr/local/lib/sysusers.d/",
            capability.sysusers.iter().collect::<Vec<_>>(),
            false,
        ),
        (
            "/usr/local/lib/tmpfiles.d/",
            capability.tmpfiles.iter().collect::<Vec<_>>(),
            false,
        ),
    ] {
        let names = integrated(prefix);
        for target in items {
            let Some(name) = target.rsplit('/').next() else {
                continue;
            };
            let belongs_to_store = if belongs {
                host_integration::unit_belongs_to_manifest(&entry.manifest, target)
            } else {
                host_integration::config_belongs_to_manifest(&entry.manifest, target)
            };
            if !belongs_to_store || !names.contains(&name) {
                continue;
            }
            let logical = format!("{prefix}{name}");
            if std::fs::metadata(paths.under_path(std::path::Path::new(&logical))).is_err() {
                missing.push(name.to_string());
            }
        }
    }
    missing.sort();
    missing.dedup();
    missing
}

pub(crate) fn status(paths: &Paths, entry: &StoreEntry) -> HostStatus {
    let Some(capability) = entry.manifest.runtime_capability.as_ref() else {
        return HostStatus::Unknown;
    };
    if !capability.host_integration_required() || entry.archived {
        return HostStatus::None;
    }
    let diagnostics = systemd::manifest_unit_diagnostics(paths, entry);
    let blocking_units: Vec<String> = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.blocking)
        .map(|diagnostic| diagnostic.unit.clone())
        .collect();
    let pending = host_integration::pending_integration(&entry.manifest);
    let missing = missing_integration_targets(paths, entry);
    if !blocking_units.is_empty() {
        let mut reasons = blocking_units;
        if reasons.is_empty() {
            reasons = pending.clone();
        }
        reasons.sort();
        reasons.dedup();
        return HostStatus::Unsupported(reasons);
    }
    if !missing.is_empty() {
        return HostStatus::Failed(missing);
    }
    if !pending.is_empty() {
        return HostStatus::Pending(pending);
    }
    HostStatus::Active
}

#[cfg(test)]
mod tests;
