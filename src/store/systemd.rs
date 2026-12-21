//! Systemd unit compatibility analysis and ExecStart launcher rewriting.

use super::command_paths::is_command_path;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path};

use super::layout;
use super::plan::{PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};
use crate::lsm;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Diagnostic {
    pub(crate) software: String,
    pub(crate) unit: String,
    pub(crate) stage: String,
    pub(crate) cause: &'static str,
    pub(crate) operation: String,
    pub(crate) blocking: bool,
    pub(crate) warning: bool,
    pub(crate) message: String,
    pub(crate) suggestion: String,
}

impl Diagnostic {
    pub(crate) fn render(&self) -> String {
        let severity = if self.blocking {
            "unsupported"
        } else if self.warning {
            "warning"
        } else {
            "note"
        };
        format!(
            "systemd compatibility {severity} [{cause}] software={software} unit={unit} stage={stage} operation={operation}: {message}; suggestion: {suggestion}",
            cause = self.cause,
            software = self.software,
            unit = self.unit,
            stage = self.stage,
            operation = self.operation,
            message = self.message,
            suggestion = self.suggestion
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn diagnostic(
    software: &str,
    unit: &str,
    stage: &str,
    cause: &'static str,
    operation: impl Into<String>,
    blocking: bool,
    warning: bool,
    message: impl Into<String>,
    suggestion: impl Into<String>,
) -> Diagnostic {
    Diagnostic {
        software: software.to_string(),
        unit: unit.to_string(),
        stage: stage.to_string(),
        cause,
        operation: operation.into(),
        blocking,
        warning,
        message: message.into(),
        suggestion: suggestion.into(),
    }
}

#[derive(Debug, Clone)]
struct Assignment {
    section: String,
    key: String,
    value: String,
    start: usize,
    end: usize,
    indent: String,
}

#[derive(Debug, Clone)]
struct ParsedUnit {
    lines: Vec<String>,
    trailing_newline: bool,
    assignments: Vec<Assignment>,
}

fn parse_unit(text: &str) -> ParsedUnit {
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    let trailing_newline = text.ends_with('\n');
    let mut assignments = Vec::new();
    let mut section = String::new();
    let mut index = 0;
    while index < lines.len() {
        let line = &lines[index];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            index += 1;
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1].trim().to_string();
            index += 1;
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            index += 1;
            continue;
        };
        let key = key.trim().to_string();
        let indent = line[..line.len() - line.trim_start().len()].to_string();
        let mut logical = value.trim().to_string();
        let start = index;
        let mut end = index;
        while logical.trim_end().ends_with('\\') && end + 1 < lines.len() {
            let without = logical.trim_end();
            logical = format!(
                "{} {}",
                &without[..without.len() - 1],
                lines[end + 1].trim()
            );
            end += 1;
        }
        assignments.push(Assignment {
            section: section.clone(),
            key,
            value: logical.trim().to_string(),
            start,
            end,
            indent,
        });
        index = end + 1;
    }
    ParsedUnit {
        lines,
        trailing_newline,
        assignments,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExecStartInfo {
    pub(crate) prefix: String,
    pub(crate) executable: String,
    pub(crate) arguments: String,
    pub(crate) store_target: Option<String>,
    pub(crate) launcher: Option<String>,
    pub(crate) rewritten: bool,
}

fn split_exec_start(value: &str) -> Option<(String, String, String)> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut prefix = String::new();
    let mut offset = 0;
    for ch in trimmed.chars() {
        if "-@:+!".contains(ch) {
            prefix.push(ch);
            offset += ch.len_utf8();
        } else {
            break;
        }
    }
    let rest = trimmed[offset..].trim_start();
    if rest.is_empty() {
        return None;
    }
    let (executable, arguments) =
        if let Some(quote) = rest.chars().next().filter(|ch| *ch == '\'' || *ch == '"') {
            let after = &rest[quote.len_utf8()..];
            let end = after.find(quote)?;
            (
                after[..end].to_string(),
                after[end + quote.len_utf8()..].trim_start().to_string(),
            )
        } else {
            match rest.split_once(char::is_whitespace) {
                Some((executable, arguments)) => {
                    (executable.to_string(), arguments.trim_start().to_string())
                }
                None => (rest.to_string(), String::new()),
            }
        };
    Some((prefix, executable, arguments))
}

fn sanitize_unit_component(unit: &str) -> String {
    let mut out = String::new();
    for ch in unit.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '@') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        "unit".to_string()
    } else {
        out
    }
}

fn launcher_for_entry(entry: &PlanEntry, unit: &str, store_id: &str) -> Option<String> {
    if !entry.target.starts_with('/') || entry.mode & 0o111 == 0 {
        return None;
    }
    if !matches!(
        entry.kind,
        PlanEntryKind::File { .. } | PlanEntryKind::Symlink { .. }
    ) {
        return None;
    }
    if let Some(host_path) = &entry.host_path {
        let valid = host_path.starts_with('/') && !host_path.split('/').any(|part| part == "..");
        return valid.then(|| host_path.clone());
    }
    if entry.origin != PlanEntryOrigin::Package {
        return None;
    }
    let relative = entry.target.strip_prefix('/')?;
    if relative.is_empty()
        || relative
            .split('/')
            .any(|part| part == ".." || part.is_empty())
    {
        return None;
    }
    Some(format!(
        "/usr/local/lib/portalis/launchers/{}/{}/{}",
        sanitize_unit_component(store_id),
        sanitize_unit_component(unit),
        relative
    ))
}

fn unit_launcher_for_entry(entry: &PlanEntry, unit: &str, store_id: &str) -> Option<String> {
    if !entry.target.starts_with('/') || entry.mode & 0o111 == 0 {
        return None;
    }
    if !matches!(
        entry.kind,
        PlanEntryKind::File { .. } | PlanEntryKind::Symlink { .. }
    ) {
        return None;
    }
    if entry.origin != PlanEntryOrigin::Package {
        return None;
    }
    let relative = entry.target.strip_prefix('/')?;
    if relative.is_empty()
        || relative
            .split('/')
            .any(|part| part == ".." || part.is_empty())
    {
        return None;
    }
    Some(format!(
        "/usr/local/lib/portalis/launchers/{}/{}/{}",
        sanitize_unit_component(store_id),
        sanitize_unit_component(unit),
        relative
    ))
}

fn resolve_launcher(
    plan: &StorePlan,
    executable: &str,
    unit: &str,
    store_id: &str,
    force_unit_launcher: bool,
) -> Option<(String, String, bool)> {
    let candidates: Vec<(String, String, Option<String>)> = plan
        .entries
        .iter()
        .filter(|entry| {
            entry.origin == PlanEntryOrigin::Package
                || (entry.package.is_none() && entry.host_path.is_some())
        })
        .filter_map(|entry| {
            let launcher = if force_unit_launcher {
                unit_launcher_for_entry(entry, unit, store_id)?
            } else {
                launcher_for_entry(entry, unit, store_id)?
            };
            Some((entry.target.clone(), launcher, entry.host_path.clone()))
        })
        .collect();
    if let Some((target, launcher, _)) = candidates
        .iter()
        .find(|(target, _, _)| target == executable)
    {
        let use_unit_launcher = launcher == executable
            && plan.entries.iter().any(|entry| {
                entry.target == *target
                    && entry.origin == PlanEntryOrigin::Package
                    && entry.package.as_deref() != Some(plan.metadata.name.as_str())
            });
        let selected = if use_unit_launcher {
            plan.entries
                .iter()
                .find(|entry| entry.target == *target && entry.origin == PlanEntryOrigin::Package)
                .and_then(|entry| unit_launcher_for_entry(entry, unit, store_id))
                .unwrap_or_else(|| launcher.clone())
        } else {
            launcher.clone()
        };
        return Some((target.clone(), selected.clone(), selected != executable));
    }
    if let Some((target, launcher, _)) = candidates
        .iter()
        .find(|(_, launcher, _)| launcher == executable)
    {
        return Some((target.clone(), launcher.clone(), false));
    }
    if is_command_path(executable) {
        let name = Path::new(executable).file_name()?.to_str()?;
        let matches: Vec<(String, String, Option<String>)> = candidates
            .iter()
            .filter(|(target, launcher, host_path)| {
                let matches_path = |path: &str| {
                    Path::new(path).file_name().and_then(|value| value.to_str()) == Some(name)
                };
                matches_path(target)
                    || matches_path(launcher)
                    || host_path.as_deref().is_some_and(matches_path)
            })
            .cloned()
            .collect();
        let unique: BTreeSet<String> = matches
            .iter()
            .map(|(_, launcher, _)| launcher.clone())
            .collect();
        if unique.len() == 1 {
            let (target, launcher, _) = matches[0].clone();
            return Some((target, launcher.clone(), launcher != executable));
        }
    }
    None
}

fn plan_requires_store_view(plan: &StorePlan) -> bool {
    plan.entries.iter().any(|entry| {
        let target = entry.target.trim_start_matches('/');
        matches!(
            target.split('/').next(),
            Some("etc" | "usr" | "lib" | "lib64" | "bin" | "sbin" | "opt" | "srv" | "var")
        )
    })
}

fn mount_namespace_block(assignments: &[Assignment]) -> Option<(&'static str, String)> {
    if let Some(namespaces) = last_value(assignments, "RestrictNamespaces") {
        if restrict_namespaces_blocks_mount(&namespaces) {
            return Some(("RestrictNamespaces", namespaces));
        }
    }
    assignments.iter().find_map(|assignment| {
        (assignment.section == "Service"
            && assignment.key == "SystemCallFilter"
            && system_call_filter_blocks_mount(assignment.value.trim()))
        .then(|| ("SystemCallFilter", assignment.value.trim().to_string()))
    })
}

fn effective_exec_start_assignments(assignments: &[Assignment]) -> Vec<&Assignment> {
    let mut effective = Vec::new();
    for assignment in assignments
        .iter()
        .filter(|assignment| assignment.section == "Service" && assignment.key == "ExecStart")
    {
        if assignment.value.trim().is_empty() {
            effective.clear();
        } else {
            effective.push(assignment);
        }
    }
    effective
}

fn has_packaged_exec_start(
    assignments: &[Assignment],
    plan: &StorePlan,
    unit: &str,
    store_id: &str,
) -> bool {
    effective_exec_start_assignments(assignments)
        .iter()
        .any(|assignment| {
            let Some((_, executable, _)) = split_exec_start(&assignment.value) else {
                return false;
            };
            if executable.contains('%') {
                return false;
            }
            resolve_launcher(plan, &executable, unit, store_id, false)
                .is_some_and(|(target, _, _)| plan.entry(&target).is_some())
        })
}

fn unit_uses_non_root_identity(assignments: &[Assignment]) -> bool {
    if let Some(user) = last_value(assignments, "User") {
        let normalized = user.trim_matches('"').to_lowercase();
        if !normalized.is_empty() && normalized != "root" && normalized != "0" {
            return true;
        }
    }
    last_value(assignments, "DynamicUser")
        .is_some_and(|value| boolean_value(&value) == Some(true) || value.starts_with('%'))
}

fn prepared_view_selection(
    assignments: &[Assignment],
    plan: &StorePlan,
    unit: &str,
    store_id: &str,
) -> bool {
    (mount_namespace_block(assignments).is_some() || unit_uses_non_root_identity(assignments))
        && plan_requires_store_view(plan)
        && has_packaged_exec_start(assignments, plan, unit, store_id)
}

#[derive(Debug, Clone)]
pub(crate) struct UnitAnalysis {
    pub(crate) service_type: String,
    pub(crate) exec_starts: Vec<ExecStartInfo>,
    pub(crate) diagnostics: Vec<Diagnostic>,
    pub(crate) rewritten: Option<String>,
    pub(crate) blocking: bool,
    pub(crate) prepared_view: bool,
}

impl UnitAnalysis {
    pub(crate) fn rewritten_exec_starts(&self) -> Vec<(String, String)> {
        self.exec_starts
            .iter()
            .filter_map(|exec| {
                exec.launcher
                    .as_ref()
                    .filter(|launcher| **launcher != exec.executable)
                    .map(|launcher| (exec.executable.clone(), launcher.clone()))
            })
            .collect()
    }
}

fn last_value(assignments: &[Assignment], key: &str) -> Option<String> {
    assignments
        .iter()
        .filter(|assignment| assignment.section == "Service" && assignment.key == key)
        .map(|assignment| assignment.value.trim().to_string())
        .next_back()
}

fn boolean_value(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" | "on" => Some(true),
        "no" | "false" | "0" | "off" => Some(false),
        _ => None,
    }
}

fn restrict_namespaces_blocks_mount(value: &str) -> bool {
    let value = value.trim().to_ascii_lowercase();
    if value.is_empty() {
        return false;
    }
    if let Some(flag) = boolean_value(&value) {
        return flag;
    }
    let (inverted, rest) = if let Some(rest) = value.strip_prefix('~') {
        (true, rest)
    } else {
        (false, value.as_str())
    };
    let has_mount = rest
        .split_whitespace()
        .any(|item| item == "mnt" || item == "mount");
    if inverted {
        !has_mount
    } else {
        has_mount
    }
}

fn system_call_filter_blocks_mount(value: &str) -> bool {
    let value = value.trim();
    let Some(rest) = value.strip_prefix('~') else {
        return false;
    };
    rest.split_whitespace().any(|item| {
        let name = item.split(':').next().unwrap_or(item);
        matches!(
            name,
            "@mount" | "@all" | "mount" | "umount2" | "unshare" | "mount_setattr" | "pivot_root"
        )
    })
}

fn bounding_set_allows_sys_admin(value: &str) -> Option<bool> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let (inverted, rest) = if let Some(rest) = value.strip_prefix('~') {
        (true, rest)
    } else {
        (false, value)
    };
    let has_sys_admin = rest.split_whitespace().any(|capability| {
        let upper = capability.to_ascii_uppercase();
        upper == "CAP_SYS_ADMIN" || upper == "SYS_ADMIN"
    });
    Some(if inverted {
        !has_sys_admin
    } else {
        has_sys_admin
    })
}

fn service_type_diagnostic(
    software: &str,
    unit: &str,
    service_type: &str,
    exec_start_count: usize,
) -> Option<Diagnostic> {
    let kind = service_type.to_ascii_lowercase();
    let supported = matches!(
        kind.as_str(),
        "simple" | "exec" | "forking" | "notify" | "notify-reload" | "oneshot" | "idle" | "dbus"
    );
    if !supported {
        return Some(diagnostic(
            software,
            unit,
            "unit-analysis",
            "unit-type",
            format!("start service Type={service_type}"),
            false,
            true,
            format!("unusual systemd Type={service_type}; Portalis preserves unit semantics and leaves the type to systemd"),
            "use a supported service type or report the unit for Portalis compatibility review",
        ));
    }
    if exec_start_count > 1 && kind != "oneshot" {
        return Some(diagnostic(
            software,
            unit,
            "unit-analysis",
            "unit-config",
            format!("start service Type={service_type}"),
            true,
            true,
            format!("multiple ExecStart= commands are only valid for Type=oneshot, found {exec_start_count} for Type={service_type}"),
            "fix the unit so only Type=oneshot declares multiple ExecStart= commands",
        ));
    }
    None
}

fn analyze_identity(
    software: &str,
    unit: &str,
    assignments: &[Assignment],
    diagnostics: &mut Vec<Diagnostic>,
) {
    if let Some(user) = last_value(assignments, "User") {
        let normalized = user.trim_matches('"').to_lowercase();
        if !user.is_empty() && normalized != "root" && normalized != "0" {
            diagnostics.push(diagnostic(
                software,
                unit,
                "start",
                "user-identity",
                "establish store host view",
                false,
                true,
                format!("User={user} selects a non-root service identity; Portalis preserves the identity and uses a prepared root-owned store view when needed"),
                "run the service as root or wait for a verified non-root runtime view design; Portalis will not convert the service to root or add setuid helpers",
            ));
        }
    }
    if let Some(dynamic) = last_value(assignments, "DynamicUser") {
        if boolean_value(&dynamic) == Some(true) || dynamic.starts_with('%') {
            diagnostics.push(diagnostic(
                software,
                unit,
                "start",
                "user-identity",
                "establish store host view",
                false,
                true,
                "DynamicUser=yes selects a dynamic non-root identity; Portalis preserves it and uses a prepared root-owned store view when needed",
                "use a static root service or wait for a verified non-root runtime view design",
            ));
        }
    }
    if let Some(userns) = last_value(assignments, "UserNS") {
        let normalized = userns.to_ascii_lowercase();
        if !userns.is_empty() && normalized != "no" && normalized != "false" && normalized != "0" {
            diagnostics.push(diagnostic(
                software,
                unit,
                "start",
                "user-identity",
                "create systemd UserNS configuration",
                false,
                true,
                format!("UserNS={userns} changes namespace and identity setup; the unit is integrated without Portalis changing it"),
                "remove UserNS= or wait for explicit validation; Portalis does not change the unit automatically",
            ));
        }
    }
    if let Some(pam) = last_value(assignments, "PAMName") {
        if !pam.is_empty() {
            diagnostics.push(diagnostic(
                software,
                unit,
                "start",
                "user-identity",
                format!("run PAM session {pam}"),
                false,
                true,
                format!("PAMName={pam} is preserved by systemd; Portalis does not manage PAM sessions and cannot verify their interaction with the launcher"),
                "verify the PAM session and user identity manually; do not expect Portalis to replace PAM",
            ));
        }
    }
    if let Some(groups) = last_value(assignments, "SupplementaryGroups") {
        if !groups.is_empty() {
            diagnostics.push(diagnostic(
                software,
                unit,
                "start",
                "user-identity",
                "preserve SupplementaryGroups",
                false,
                false,
                format!("SupplementaryGroups={groups} is preserved by systemd; Portalis does not clear supplementary groups"),
                "no action required",
            ));
        }
    }
    if let Some(group) = last_value(assignments, "Group") {
        if !group.is_empty() {
            diagnostics.push(diagnostic(
                software,
                unit,
                "start",
                "user-identity",
                "preserve Group",
                false,
                false,
                format!("Group={group} is preserved by systemd; the launcher and pstratum do not change it"),
                "no action required",
            ));
        }
    }
    if let Some(umask) = last_value(assignments, "UMask") {
        if !umask.is_empty() {
            let valid = umask.len() <= 4 && umask.chars().all(|ch| ch.is_digit(8));
            diagnostics.push(diagnostic(
                software,
                unit,
                "start",
                "user-identity",
                "apply UMask",
                !valid,
                true,
                if valid {
                    format!("UMask={umask} is preserved by systemd; Portalis does not override the service umask")
                } else {
                    format!("UMask={umask} is not a valid octal umask")
                },
                if valid {
                    "no action required".to_string()
                } else {
                    "fix the unit UMask= value".to_string()
                },
            ));
        }
    }
}

fn analyze_sandbox(
    software: &str,
    unit: &str,
    assignments: &[Assignment],
    diagnostics: &mut Vec<Diagnostic>,
) {
    const PRESERVED: &[&str] = &[
        "ProtectSystem",
        "ProtectHome",
        "PrivateTmp",
        "PrivateDevices",
        "ReadOnlyPaths",
        "ReadWritePaths",
        "InaccessiblePaths",
        "BindPaths",
        "BindReadOnlyPaths",
        "TemporaryFileSystem",
        "RuntimeDirectory",
        "SystemCallArchitectures",
        "SystemCallErrorNumber",
        "RestrictAddressFamilies",
        "RestrictSUIDSGID",
        "LockPersonality",
        "MemoryDenyWriteExecute",
        "SecureBits",
        "RestrictRealtime",
        "RestrictClock",
        "ProtectKernelTunables",
        "ProtectKernelModules",
        "ProtectKernelLogs",
        "ProtectControlGroups",
        "ProtectProc",
        "ProcSubset",
    ];
    let keys: BTreeSet<String> = assignments
        .iter()
        .filter(|assignment| assignment.section == "Service")
        .map(|assignment| assignment.key.clone())
        .collect();
    for key in keys {
        let value = last_value(assignments, &key).unwrap_or_default();
        match key.as_str() {
            "RootDirectory" | "RootImage" => diagnostics.push(diagnostic(
                software,
                unit,
                "start",
                "systemd-sandbox",
                format!("execute launcher under {key}"),
                true,
                true,
                format!("{key}={value} changes the service root and hides the host Portalis launcher and /portalis/runtime/pstratum"),
                "do not use RootDirectory/RootImage with host systemd integration; Portalis does not rewrite or remove these settings",
            )),
            "RestrictNamespaces" => {
                if restrict_namespaces_blocks_mount(&value) {
                    diagnostics.push(diagnostic(
                        software,
                        unit,
                        "start",
                        "systemd-sandbox",
                        "create mount namespace for content view",
                        false,
                        true,
                        format!("RestrictNamespaces={value} blocks mount namespace creation in the service; Portalis can use a prepared shared Store view when the Store requires a filesystem view, preserving this unit restriction"),
                        "keep RestrictNamespaces and the original unit sandbox; automatic view selection decides whether a prepared view is required",
                    ));
                } else if !value.is_empty() {
                    diagnostics.push(diagnostic(
                        software,
                        unit,
                        "start",
                        "systemd-sandbox",
                        "create mount namespace for content view",
                        false,
                        false,
                        format!("RestrictNamespaces={value} is preserved; pstratum requires the mount namespace and will fail closed if it is blocked"),
                        "verify the namespace list permits mount namespaces",
                    ));
                }
            }
            "SystemCallFilter" => {
                let filters: Vec<&str> = assignments
                    .iter()
                    .filter(|assignment| {
                        assignment.section == "Service" && assignment.key == "SystemCallFilter"
                    })
                    .map(|assignment| assignment.value.trim())
                    .filter(|value| !value.is_empty())
                    .collect();
                if let Some(blocking) = filters
                    .iter()
                    .copied()
                    .find(|value| system_call_filter_blocks_mount(value))
                {
                    diagnostics.push(diagnostic(
                        software,
                        unit,
                        "start",
                        "systemd-sandbox",
                        "call unshare/mount for content view",
                        false,
                        true,
                        format!("SystemCallFilter={blocking} denies mount/unshare system calls in the service; Portalis can use a prepared shared Store view when the Store requires a filesystem view, preserving SystemCallFilter"),
                        "keep SystemCallFilter and the original unit sandbox; automatic view selection decides whether a prepared view is required",
                    ));
                } else if let Some(value) = filters.last().copied() {
                    diagnostics.push(diagnostic(
                        software,
                        unit,
                        "start",
                        "systemd-sandbox",
                        "call unshare/mount for content view",
                        false,
                        true,
                        format!("SystemCallFilter={value} is preserved; an allow-list that omits mount/unshare/mount_setattr will make pstratum fail closed"),
                        "include the mount-related system calls or inspect the failure with pstratum diagnostics",
                    ));
                }
            }
            "CapabilityBoundingSet" => {
                if let Some(allowed) = bounding_set_allows_sys_admin(&value) {
                    if !allowed {
                        diagnostics.push(diagnostic(
                            software,
                            unit,
                            "start",
                            "systemd-sandbox",
                            "use CAP_SYS_ADMIN for mount namespace",
                            false,
                            true,
                            format!("CapabilityBoundingSet={value} removes CAP_SYS_ADMIN required by pstratum for the content view"),
                            "include CAP_SYS_ADMIN or use a compatible runtime view; Portalis will not add capabilities to the unit",
                        ));
                    } else {
                        diagnostics.push(diagnostic(
                            software,
                            unit,
                            "start",
                            "systemd-sandbox",
                            "use CAP_SYS_ADMIN for mount namespace",
                            false,
                            false,
                            format!("CapabilityBoundingSet={value} preserves CAP_SYS_ADMIN"),
                            "no action required",
                        ));
                    }
                }
            }
            "AmbientCapabilities" => diagnostics.push(diagnostic(
                software,
                unit,
                "start",
                "systemd-sandbox",
                "preserve ambient capabilities",
                false,
                false,
                format!("AmbientCapabilities={value} is preserved by systemd and not changed by Portalis"),
                "no action required",
            )),
            "NoNewPrivileges" => diagnostics.push(diagnostic(
                software,
                unit,
                "start",
                "systemd-sandbox",
                "preserve NoNewPrivileges",
                false,
                false,
                format!("NoNewPrivileges={value} is preserved by systemd; Portalis does not disable it"),
                "no action required",
            )),
            "AppArmorProfile" => {
                if !value.is_empty() && value != "unconfined" {
                    diagnostics.push(diagnostic(
                        software,
                        unit,
                        "start",
                        "apparmor",
                        format!("execute launcher under AppArmorProfile={value}"),
                        false,
                        true,
                        format!("AppArmorProfile={value} restricts the launcher/pstratum chain; the profile must allow /portalis/runtime/pstratum and the store executable"),
                        "use an audit-reviewed profile that keeps AppArmor enforcing; do not switch to complain or unconfined",
                    ));
                }
            }
            "SELinuxContext" => diagnostics.push(diagnostic(
                software,
                unit,
                "start",
                "selinux",
                format!("execute launcher under SELinuxContext={value}"),
                false,
                true,
                format!("SELinuxContext={value} selects a domain for the launcher/pstratum chain; domain transitions and file labels must permit portalis runtime execution"),
                "inspect AVC denials and install a minimal SELinux policy transition if needed; Portalis does not disable SELinux",
            )),
            _ if PRESERVED.contains(&key.as_str()) => diagnostics.push(diagnostic(
                software,
                unit,
                "start",
                "systemd-sandbox",
                format!("preserve {key}"),
                false,
                false,
                format!("{key}={value} is preserved by systemd; if it blocks mount or file access pstratum fails closed and reports the cause"),
                "no automatic unit change; inspect the service sandbox if startup fails",
            )),
            _ => {}
        }
    }
}

fn rewrite_lines(parsed: &ParsedUnit, replacements: &[(usize, usize, String)]) -> String {
    let mut output = Vec::new();
    let mut index = 0;
    while index < parsed.lines.len() {
        if let Some((_start, end, replacement)) =
            replacements.iter().find(|(start, _, _)| *start == index)
        {
            output.push(replacement.clone());
            index = end + 1;
        } else {
            output.push(parsed.lines[index].clone());
            index += 1;
        }
    }
    let mut text = output.join("\n");
    if parsed.trailing_newline {
        text.push('\n');
    }
    text
}

fn validate_unit_absolute_path(value: &str) -> Result<(), String> {
    if value.is_empty()
        || value
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
        || value.contains(['"', '\'', '\\', '%'])
    {
        return Err(format!("unsupported path syntax: {value:?}"));
    }
    let path = Path::new(value);
    if !path.is_absolute() {
        return Err(format!("path must be absolute: {value:?}"));
    }
    for component in path.components() {
        if !matches!(component, Component::RootDir | Component::Normal(_)) {
            return Err(format!("path contains an unsafe component: {value:?}"));
        }
    }
    Ok(())
}

fn map_environment_file(
    store_root: Option<&Path>,
    logical: &str,
    optional: bool,
) -> Result<String, String> {
    validate_unit_absolute_path(logical)?;
    let store_root = store_root
        .ok_or_else(|| "store root is unavailable for EnvironmentFile mapping".to_string())?;
    let root_text = store_root.to_string_lossy();
    if root_text.is_empty()
        || root_text
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '"' | '\'' | '\\'))
    {
        return Err(format!(
            "store root cannot be represented in a systemd EnvironmentFile path: {root_text:?}"
        ));
    }
    let relative = logical.trim_start_matches('/');
    let candidate = store_root.join(relative);
    match fs::symlink_metadata(&candidate) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
                return Err(format!(
                    "EnvironmentFile {logical} is not a regular file in the store"
                ));
            }
            let canonical_root = fs::canonicalize(store_root)
                .map_err(|error| format!("cannot resolve store root {root_text}: {error}"))?;
            let canonical_file = fs::canonicalize(&candidate)
                .map_err(|error| format!("cannot resolve EnvironmentFile {logical}: {error}"))?;
            if !canonical_file.starts_with(&canonical_root) {
                return Err(format!(
                    "EnvironmentFile {logical} resolves outside the store root"
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && optional => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "required EnvironmentFile {logical} is missing from the store"
            ))
        }
        Err(error) => {
            return Err(format!(
                "cannot inspect EnvironmentFile {logical} in the store: {error}"
            ))
        }
    }
    Ok(candidate.to_string_lossy().to_string())
}

fn unit_prefix(unit: &str) -> &str {
    let without_suffix = unit.rsplit_once('.').map_or(unit, |(prefix, _)| prefix);
    without_suffix
        .split_once('@')
        .map_or(without_suffix, |(prefix, _)| prefix)
}

fn expand_environment_file_specifiers(value: &str, unit: &str) -> Result<String, String> {
    let mut expanded = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            expanded.push(ch);
            continue;
        }
        match chars.next() {
            Some('p') => expanded.push_str(unit_prefix(unit)),
            Some(other) => {
                return Err(format!(
                    "unsupported specifier %{other} in EnvironmentFile={value}"
                ))
            }
            None => return Err(format!("unterminated specifier in EnvironmentFile={value}")),
        }
    }
    Ok(expanded)
}

fn parse_environment_file_value(value: &str, unit: &str) -> Result<Vec<(bool, String)>, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.contains(['"', '\'', '\\']) {
        return Err(format!(
            "unsupported quoting or escaping in EnvironmentFile={trimmed}"
        ));
    }
    let expanded = expand_environment_file_specifiers(trimmed, unit)?;
    let mut files = Vec::new();
    for token in expanded.split_whitespace() {
        let (optional, path) = match token.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, token),
        };
        if path.is_empty() {
            return Err("EnvironmentFile contains an empty path".to_string());
        }
        validate_unit_absolute_path(path)?;
        files.push((optional, path.to_string()));
    }
    Ok(files)
}

fn analyze_environment_files(
    software: &str,
    unit: &str,
    parsed: &ParsedUnit,
    store_root: Option<&Path>,
    replacements: &mut Vec<(usize, usize, String)>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for assignment in parsed
        .assignments
        .iter()
        .filter(|assignment| assignment.section == "Service" && assignment.key == "EnvironmentFile")
    {
        if assignment.value.trim().is_empty() {
            continue;
        }
        let files = match parse_environment_file_value(&assignment.value, unit) {
            Ok(files) => files,
            Err(error) => {
                diagnostics.push(diagnostic(
                    software,
                    unit,
                    "unit-analysis",
                    "environment-file",
                    "resolve EnvironmentFile paths",
                    true,
                    true,
                    error,
                    "use plain absolute EnvironmentFile paths provided by the store, optionally prefixed with '-'; Portalis does not rewrite host configuration",
                ));
                continue;
            }
        };
        let mut mapped = Vec::new();
        let mut failed = false;
        for (optional, logical) in &files {
            match map_environment_file(store_root, logical, *optional) {
                Ok(path) => mapped.push(format!("{}{}", if *optional { "-" } else { "" }, path)),
                Err(error) => {
                    diagnostics.push(diagnostic(
                        software,
                        unit,
                        "unit-analysis",
                        "environment-file",
                        format!("resolve EnvironmentFile={logical}"),
                        true,
                        true,
                        error,
                        "provide the configuration file inside the store or mark the EnvironmentFile entry optional with '-'",
                    ));
                    failed = true;
                }
            }
        }
        if !failed && !mapped.is_empty() {
            replacements.push((
                assignment.start,
                assignment.end,
                format!("{}EnvironmentFile={}", assignment.indent, mapped.join(" ")),
            ));
        }
    }
}

fn analyze_extra_commands(
    software: &str,
    unit: &str,
    parsed: &ParsedUnit,
    store_id: &str,
    plan: &StorePlan,
    diagnostics: &mut Vec<Diagnostic>,
    replacements: &mut Vec<(usize, usize, String)>,
) {
    let prepared_view = prepared_view_selection(&parsed.assignments, plan, unit, store_id);
    for assignment in parsed.assignments.iter().filter(|assignment| {
        assignment.section == "Service"
            && matches!(
                assignment.key.as_str(),
                "ExecStartPre"
                    | "ExecStartPost"
                    | "ExecReload"
                    | "ExecStop"
                    | "ExecStopPost"
                    | "ExecCondition"
            )
    }) {
        let Some((prefix, executable, arguments)) = split_exec_start(&assignment.value) else {
            continue;
        };
        if executable.contains('%') {
            diagnostics.push(diagnostic(
                software,
                unit,
                "unit-analysis",
                "exec-command",
                format!("resolve {} executable", assignment.key),
                true,
                true,
                format!(
                    "{} executable {executable} uses a systemd specifier that cannot be resolved to a store launcher",
                    assignment.key
                ),
                "use an explicit packaged executable path or remove the specifier",
            ));
            continue;
        }
        if safe_host_extra_command(&executable, &arguments) {
            continue;
        }
        match resolve_launcher(plan, &executable, unit, store_id, prepared_view) {
            Some((_, launcher, true)) => {
                let line = format!(
                    "{}{}={prefix}{}{}{arguments}",
                    assignment.indent,
                    assignment.key,
                    launcher,
                    if arguments.is_empty() { "" } else { " " }
                );
                replacements.push((assignment.start, assignment.end, line));
            }
            Some((_, _, false)) => {
                diagnostics.push(diagnostic(
                    software,
                    unit,
                    "unit-analysis",
                    "exec-command",
                    format!("resolve {} executable", assignment.key),
                    true,
                    true,
                    format!(
                        "{} executable {executable} resolves only to a host path, not to a Portalis store launcher",
                        assignment.key
                    ),
                    "use an explicit packaged executable path that maps to a store launcher",
                ));
            }
            None => {
                diagnostics.push(diagnostic(
                    software,
                    unit,
                    "unit-analysis",
                    "exec-command",
                    format!("resolve {} executable", assignment.key),
                    true,
                    true,
                    format!(
                        "{} executable {executable} does not resolve to a Portalis store executable",
                        assignment.key
                    ),
                    "use an explicit packaged executable path; Portalis will not run host binaries from extra unit commands",
                ));
            }
        }
    }
}

fn safe_host_extra_command(executable: &str, arguments: &str) -> bool {
    match executable {
        "/bin/true" | "/usr/bin/true" | "/bin/false" | "/usr/bin/false" => true,
        "/bin/kill" | "/usr/bin/kill" => {
            let tokens: Vec<&str> = arguments.split_whitespace().collect();
            if tokens.is_empty() || tokens.len() > 2 {
                return false;
            }
            let has_main_pid = tokens.contains(&"$MAINPID");
            if !has_main_pid {
                return false;
            }
            tokens.iter().all(|token| {
                *token == "$MAINPID"
                    || (token.starts_with('-')
                        && token.len() > 1
                        && token[1..].chars().all(|ch| ch.is_ascii_alphanumeric()))
            })
        }
        _ => false,
    }
}

fn path_is_under_merged_view(path: &str) -> bool {
    const MERGED: [&str; 9] = [
        "/etc", "/usr", "/var", "/lib", "/lib64", "/bin", "/sbin", "/opt", "/srv",
    ];
    let path = Path::new(path);
    MERGED.iter().any(|root| {
        path.strip_prefix(root)
            .is_ok_and(|rest| rest.components().next().is_some())
    })
}

fn analyze_path_directives(
    software: &str,
    unit: &str,
    assignments: &[Assignment],
    diagnostics: &mut Vec<Diagnostic>,
) {
    for key in [
        "StateDirectory",
        "CacheDirectory",
        "LogsDirectory",
        "ConfigurationDirectory",
    ] {
        if assignments.iter().any(|assignment| {
            assignment.section == "Service"
                && assignment.key == key
                && !assignment.value.trim().is_empty()
        }) {
            diagnostics.push(diagnostic(
                software,
                unit,
                "start",
                "systemd-path",
                format!("apply {key}"),
                false,
                true,
                format!(
                    "{key} is preserved by systemd; the store view may redirect /var and /etc access, so verify the service directory state after integration"
                ),
                "do not use systemd-managed State/Cache/Logs/Configuration directories with this runtime; use Store paths understood by the application and report the unit for compatibility review",
            ));
        }
    }
    if let Some(value) = last_value(assignments, "WorkingDirectory") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            let optional = trimmed.starts_with('-');
            let path = trimmed.strip_prefix('-').unwrap_or(trimmed);
            let invalid = validate_unit_absolute_path(path).err();
            if invalid.is_none() && path_is_under_merged_view(path) {
                diagnostics.push(diagnostic(
                    software,
                    unit,
                    "start",
                    "systemd-path",
                    "set working directory before launching pstratum",
                    false,
                    true,
                    format!(
                        "WorkingDirectory={value} points into a directory merged by the store view; systemd applies it before the launcher runs, so verify the working directory inside the service"
                    ),
                    "use WorkingDirectory=/ or a host-shared runtime path such as /run or /tmp; do not rely on store-merged directories as the systemd working directory",
                ));
            } else if let Some(error) = invalid {
                diagnostics.push(diagnostic(
                    software,
                    unit,
                    "start",
                    "systemd-path",
                    "set working directory before launching pstratum",
                    true,
                    true,
                    format!("WorkingDirectory={value} cannot be mapped safely: {error}"),
                    "use an absolute clean directory path or WorkingDirectory=/",
                ));
            } else {
                let _ = optional;
            }
        }
    }
    if let Some(value) = last_value(assignments, "PIDFile") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            let valid = validate_unit_absolute_path(trimmed).is_ok()
                && (trimmed.starts_with("/run/") || trimmed.starts_with("/var/run/"))
                || (validate_unit_absolute_path(trimmed).is_err()
                    && !trimmed.starts_with('/')
                    && !trimmed.contains(['%', '"', '\'', '\\'])
                    && Path::new(trimmed)
                        .components()
                        .all(|component| matches!(component, Component::Normal(_))));
            if !valid {
                diagnostics.push(diagnostic(
                    software,
                    unit,
                    "start",
                    "systemd-path",
                    format!("track PIDFile={value}"),
                    false,
                    true,
                    format!(
                        "PIDFile={value} is outside the host-shared /run or /var/run area; verify that the service PID file is visible to the host systemd manager"
                    ),
                    "place PIDFile under /run or relative to /run, or report the unit for compatibility review",
                ));
            }
        }
    }
}

pub(crate) fn analyze_unit(
    software: &str,
    unit: &str,
    text: &str,
    plan: &StorePlan,
) -> UnitAnalysis {
    analyze_unit_inner(software, unit, "default", text, plan, None)
}

pub(crate) fn analyze_unit_for_store(
    software: &str,
    unit: &str,
    store_id: &str,
    store_root: &Path,
    text: &str,
    plan: &StorePlan,
) -> UnitAnalysis {
    analyze_unit_inner(software, unit, store_id, text, plan, Some(store_root))
}

fn analyze_unit_inner(
    software: &str,
    unit: &str,
    store_id: &str,
    text: &str,
    plan: &StorePlan,
    store_root: Option<&Path>,
) -> UnitAnalysis {
    let parsed = parse_unit(text);
    let mut diagnostics = Vec::new();
    let mut exec_starts = Vec::new();
    let mut replacements = Vec::new();
    let effective_exec_starts = effective_exec_start_assignments(&parsed.assignments);
    let prepared_required = prepared_view_selection(&parsed.assignments, plan, unit, store_id);
    for assignment in effective_exec_starts {
        let Some((prefix, executable, arguments)) = split_exec_start(&assignment.value) else {
            continue;
        };
        if executable.contains('%') {
            diagnostics.push(diagnostic(
                software,
                unit,
                "unit-analysis",
                "exec-start",
                "resolve ExecStart executable",
                true,
                true,
                format!("ExecStart executable {executable} uses a systemd specifier that cannot be resolved to a store launcher"),
                "use an explicit absolute executable path in ExecStart=",
            ));
        }
        let resolved = if executable.contains('%') {
            None
        } else {
            resolve_launcher(plan, &executable, unit, store_id, prepared_required)
        };
        let (store_target, launcher, rewritten) = match resolved {
            Some((target, launcher, rewritten)) => (Some(target), Some(launcher), rewritten),
            None => {
                diagnostics.push(diagnostic(
                    software,
                    unit,
                    "unit-analysis",
                    "exec-start",
                    format!("launch ExecStart executable {executable}"),
                    true,
                    true,
                    format!("ExecStart executable {executable} does not resolve to a Portalis-managed launcher in this store"),
                    "ensure the unit ExecStart points to a packaged command or report the unit for compatibility review; Portalis will not silently execute a host binary",
                ));
                (None, None, false)
            }
        };
        if rewritten {
            if let Some(launcher) = launcher.as_deref() {
                let line = format!(
                    "{}ExecStart={prefix}{launcher}{}{arguments}",
                    assignment.indent,
                    if arguments.is_empty() { "" } else { " " }
                );
                replacements.push((assignment.start, assignment.end, line));
            }
        }
        exec_starts.push(ExecStartInfo {
            prefix,
            executable,
            arguments,
            store_target,
            launcher,
            rewritten,
        });
    }

    analyze_environment_files(
        software,
        unit,
        &parsed,
        store_root,
        &mut replacements,
        &mut diagnostics,
    );
    analyze_extra_commands(
        software,
        unit,
        &parsed,
        store_id,
        plan,
        &mut diagnostics,
        &mut replacements,
    );
    analyze_path_directives(software, unit, &parsed.assignments, &mut diagnostics);
    let service_type = last_value(&parsed.assignments, "Type").unwrap_or_else(|| "simple".into());
    if let Some(diag) = service_type_diagnostic(software, unit, &service_type, exec_starts.len()) {
        diagnostics.push(diag);
    }
    if service_type.eq_ignore_ascii_case("notify-reload") {
        diagnostics.push(diagnostic(
            software,
            unit,
            "start",
            "unit-type",
            "preserve notify-reload protocol",
            false,
            false,
            "Type=notify-reload semantics are preserved through the same-PID exec chain; NotifyAccess is not changed",
            "no action required",
        ));
    }
    if service_type.eq_ignore_ascii_case("forking") {
        diagnostics.push(diagnostic(
            software,
            unit,
            "start",
            "unit-type",
            "preserve forking/PIDFile semantics",
            false,
            false,
            "Type=forking and PIDFile= are left to systemd; the launcher/pstratum exec chain does not add an extra process layer",
            "no action required",
        ));
    }
    analyze_identity(software, unit, &parsed.assignments, &mut diagnostics);
    analyze_sandbox(software, unit, &parsed.assignments, &mut diagnostics);
    let blocker = mount_namespace_block(&parsed.assignments);
    let view_required = plan_requires_store_view(plan);
    let store_exec = has_packaged_exec_start(&parsed.assignments, plan, unit, store_id);
    let (mode_message, mode_suggestion) = if prepared_required {
        if let Some((kind, value)) = blocker.as_ref() {
            (
                format!(
                    "prepared shared Store view selected: the Store requires a filesystem view and {kind}={value} blocks mount namespace creation or mount/unshare in the service"
                ),
                "keep the original unit sandbox; systemd BindPaths attaches the prepared Store view",
            )
        } else {
            (
                "prepared shared Store view selected: the Store requires a filesystem view and the unit selects a non-root identity"
                    .to_string(),
                "systemd BindPaths attaches the prepared root-owned Store view to the unit",
            )
        }
    } else if blocker.is_some() && !view_required {
        (
            "inline Store view selected: the unit blocks mount namespace creation, but the Store has no filesystem view requirement"
                .to_string(),
            "no prepared view is needed for this Store",
        )
    } else if blocker.is_some() && !store_exec {
        (
            "inline Store view selected: the unit blocks mount namespace creation, but its ExecStart does not resolve to a packaged Store executable"
                .to_string(),
            "no prepared view is needed for this unit",
        )
    } else {
        (
            "inline Store view selected: the unit does not block mount namespace creation for a Store that requires a filesystem view"
                .to_string(),
            "no prepared view is needed",
        )
    };
    diagnostics.push(diagnostic(
        software,
        unit,
        "unit-analysis",
        "view-mode",
        "select Store view creation mode",
        false,
        false,
        mode_message,
        mode_suggestion,
    ));

    let blocking = diagnostics.iter().any(|diag| diag.blocking);
    if !blocking && !replacements.is_empty() {
        diagnostics.push(diagnostic(
            software,
            unit,
            "unit-analysis",
            "lsm-profile-attachment",
            "rewrite ExecStart to a Portalis launcher",
            false,
            true,
            "ExecStart executable path differs from the packaged launcher path; AppArmor/SELinux attachment by executable path may change",
            "verify the host AppArmor/SELinux profile still constrains the launched program; Portalis does not disable or relax host LSM policy",
        ));
    }
    let rewritten = if !blocking && !replacements.is_empty() {
        Some(rewrite_lines(&parsed, &replacements))
    } else {
        None
    };
    UnitAnalysis {
        service_type,
        exec_starts,
        diagnostics,
        rewritten,
        blocking,
        prepared_view: prepared_required,
    }
}

pub(crate) fn exec_start_paths(text: &str) -> Vec<String> {
    let parsed = parse_unit(text);
    let mut paths = Vec::new();
    for assignment in parsed
        .assignments
        .iter()
        .filter(|assignment| assignment.section == "Service" && assignment.key == "ExecStart")
    {
        if let Some((_, executable, _)) = split_exec_start(&assignment.value) {
            paths.push(executable);
        }
    }
    paths
}

pub(crate) fn host_environment_diagnostics(
    software: &str,
    unit: &str,
    launchers: &[String],
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let security = lsm::current();
    if let Some(profile) = security.apparmor.as_deref() {
        diagnostics.push(diagnostic(
            software,
            unit,
            "runtime",
            "apparmor",
            "execute Portalis launcher",
            false,
            true,
            format!("current process is confined by AppArmor profile '{profile}'; the profile must allow the launcher and /portalis/runtime/pstratum"),
            "use an audit-reviewed AppArmor profile/rule set that keeps enforcement enabled",
        ));
    }
    if security.apparmor_unknown {
        diagnostics.push(diagnostic(
            software,
            unit,
            "runtime",
            "apparmor",
            "inspect AppArmor context",
            false,
            true,
            format!(
                "AppArmor state or context could not be confirmed (enabled={:?}); any AppArmor restriction is unknown",
                security.apparmor_enabled
            ),
            "inspect AppArmor status read-only; Portalis does not guess or modify AppArmor policy",
        ));
    }
    let unit_stem = unit.split('.').next().unwrap_or(unit);
    let profile_names = lsm::loaded_apparmor_profiles();
    for (profile, mode) in profile_names {
        let matches = profile == software
            || profile == unit
            || profile == unit_stem
            || launchers.contains(&profile);
        if !matches {
            continue;
        }
        diagnostics.push(diagnostic(
            software,
            unit,
            "start",
            "apparmor",
            "execute /portalis/runtime/pstratum",
            false,
            true,
            format!("AppArmor profile '{profile}' ({mode}) has a name matching this service/launcher; this is a profile-name match only and attachment binding was not confirmed by this read-only check, so a host profile may deny executing /portalis/runtime/pstratum"),
            "verify the profile attachment and keep AppArmor enforcing; add an audit-reviewed allow rule for the Portalis launcher→pstratum transition, or use a compatible Portalis-managed profile; do not unload the profile or use unconfined",
        ));
    }
    if security.selinux == lsm::SelinuxState::Enforcing {
        diagnostics.push(diagnostic(
            software,
            unit,
            "start",
            "selinux",
            "execute /portalis/runtime/pstratum",
            false,
            true,
            format!(
                "SELinux is enforcing (context {}); domain transitions and labels must allow the launcher/pstratum chain and mount namespace setup",
                security.selinux_context.as_deref().unwrap_or("unknown")
            ),
            "inspect AVC denials (ausearch -m avc / journalctl -k) and install a minimal SELinux policy transition if needed; Portalis does not disable SELinux or set permissive",
        ));
    }
    if security.selinux_unknown {
        diagnostics.push(diagnostic(
            software,
            unit,
            "start",
            "selinux",
            "inspect SELinux context",
            false,
            true,
            format!(
                "SELinux state or context could not be confirmed (state={}); any SELinux restriction is unknown",
                security.selinux.as_str()
            ),
            "inspect SELinux status and AVC logs read-only; Portalis does not guess or modify SELinux policy",
        ));
    }
    diagnostics
}

pub(crate) fn dropin_diagnostics(
    paths: &crate::paths::Paths,
    software: &str,
    unit: &str,
) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for logical in [
        format!("/etc/systemd/system/{unit}.d"),
        format!("/usr/local/lib/systemd/system/{unit}.d"),
        format!("/run/systemd/system/{unit}.d"),
    ] {
        let directory = paths.under_path(Path::new(&logical));
        let Ok(metadata) = std::fs::symlink_metadata(&directory) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        let has_override = entries.flatten().any(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.ends_with(".conf"))
        });
        if has_override {
            diagnostics.push(diagnostic(
                software,
                unit,
                "start",
                "systemd-dropin",
                format!("apply host drop-in directory {logical}"),
                false,
                true,
                format!("host drop-in directory {logical} exists and is preserved; drop-ins may override ExecStart= or sandbox settings after Portalis integration"),
                "review the drop-in files and systemd-analyze verify; Portalis does not modify or delete host drop-ins",
            ));
        }
    }
    diagnostics
}

pub(crate) fn manifest_unit_diagnostics(
    paths: &crate::paths::Paths,
    entry: &layout::StoreEntry,
) -> Vec<Diagnostic> {
    let Some(capability) = entry.manifest.runtime_capability.as_ref() else {
        return Vec::new();
    };
    let software = entry.manifest.plan.metadata.name.as_str();
    let integrated: std::collections::BTreeSet<&str> = entry
        .manifest
        .host_integration
        .iter()
        .filter_map(|item| item.path.strip_prefix("/usr/local/lib/systemd/system/"))
        .collect();
    let mut all = Vec::new();
    for target in &capability.services {
        let unit_name = target.rsplit('/').next().unwrap_or(target);
        let is_integrated = integrated.contains(unit_name);
        if !is_integrated
            && !super::host_integration::unit_belongs_to_manifest(&entry.manifest, target)
        {
            continue;
        }
        let path = entry.path.join(target.trim_start_matches('/'));
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let analysis = analyze_unit_for_store(
            software,
            unit_name,
            &entry.manifest.id,
            &entry.path,
            &text,
            &entry.manifest.plan,
        );
        let launchers: Vec<String> = analysis
            .exec_starts
            .iter()
            .filter_map(|exec| exec.launcher.clone())
            .collect();
        if !is_integrated {
            all.push(diagnostic(
                software,
                unit_name,
                "host-integration",
                "not-integrated",
                "link unit into /usr/local/lib/systemd/system",
                false,
                true,
                "unit belongs to this store but is not integrated into the host systemd unit path",
                "review the compatibility diagnostics for this unit and resolve them before enabling the service",
            ));
        }
        all.extend(analysis.diagnostics);
        all.extend(host_environment_diagnostics(
            software, unit_name, &launchers,
        ));
        all.extend(dropin_diagnostics(paths, software, unit_name));
    }
    all
}

#[cfg(test)]
mod tests;
