//! Read-only view of the current store unit.

use anyhow::Result;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::paths::Paths;
use crate::store::depends::{Dependency, VersionOp};
use crate::store::host_integration;
use crate::store::layout::{self, HostIntegrationEntry, StoreEntry};
use crate::store::lifecycle::PackageFormat;

enum Selection {
    Unit(Box<StoreEntry>),
    NoUnit,
    Ambiguous(Vec<String>),
    Unreadable,
}

pub(crate) fn run(paths: &Paths) -> Result<()> {
    let active = match layout::list_active_entries(paths) {
        Ok(entries) => entries,
        Err(error) => {
            crate::say!(
                "cannot determine the current unit: reading active stores failed: {error:#}"
            );
            return Ok(());
        }
    };
    if active.len() > 1 {
        let names: Vec<_> = active
            .iter()
            .map(|entry| {
                format!(
                    "{} {}",
                    layout::printable(&entry.manifest.plan.metadata.name),
                    layout::printable(&entry.manifest.plan.metadata.version)
                )
            })
            .collect();
        crate::say!(
            "cannot determine the current unit: multiple active store units exist ({}); no unit was selected",
            names.join(", ")
        );
        return Ok(());
    }
    if active.len() == 1 {
        let output = render_unit(paths, &active[0])?;
        for line in output.lines() {
            crate::say!("{line}");
        }
        return Ok(());
    }
    let entries = match layout::list_entries(paths) {
        Ok(entries) => entries,
        Err(error) => {
            crate::say!(
                "cannot determine the current unit: reading store records failed: {error:#}"
            );
            return Ok(());
        }
    };
    match select_current(paths, &entries)? {
        Selection::Unit(entry) => {
            let output = render_unit(paths, &entry)?;
            for line in output.lines() {
                crate::say!("{line}");
            }
        }
        Selection::NoUnit => crate::say!(
            "no current unit: no active store is installed (and no single archived unit exists)"
        ),
        Selection::Ambiguous(names) => crate::say!(
            "cannot determine the current unit: multiple store units exist ({}); no unit was selected",
            names.join(", ")
        ),
        Selection::Unreadable => crate::say!(
            "cannot determine the current unit: store records are unreadable or damaged (manifest permission denied or invalid)"
        ),
    }
    Ok(())
}

fn select_current(paths: &Paths, entries: &[StoreEntry]) -> Result<Selection> {
    let active: Vec<_> = entries.iter().filter(|entry| !entry.archived).collect();
    if active.len() == 1 {
        return Ok(Selection::Unit(Box::new(active[0].clone())));
    }
    if active.len() > 1 {
        return Ok(Selection::Ambiguous(
            active
                .iter()
                .map(|entry| {
                    format!(
                        "{} {}",
                        layout::printable(&entry.manifest.plan.metadata.name),
                        layout::printable(&entry.manifest.plan.metadata.version)
                    )
                })
                .collect(),
        ));
    }
    let archived: Vec<_> = entries.iter().filter(|entry| entry.archived).collect();
    if archived.len() == 1 {
        return Ok(Selection::Unit(Box::new(archived[0].clone())));
    }
    if archived.len() > 1 {
        return Ok(Selection::Ambiguous(
            archived
                .iter()
                .map(|entry| {
                    format!(
                        "{} {} (archived)",
                        layout::printable(&entry.manifest.plan.metadata.name),
                        layout::printable(&entry.manifest.plan.metadata.version)
                    )
                })
                .collect(),
        ));
    }
    if has_unreadable_manifest(paths) {
        return Ok(Selection::Unreadable);
    }
    Ok(Selection::NoUnit)
}

fn has_unreadable_manifest(paths: &Paths) -> bool {
    !layout::store_manifest_problems(paths).is_empty()
}

fn render_unit(paths: &Paths, entry: &StoreEntry) -> Result<String> {
    let manifest = &entry.manifest;
    let name = layout::printable(&manifest.plan.metadata.name);
    let version = layout::printable(&manifest.plan.metadata.version);
    let mut out = String::new();
    let _ = writeln!(out, "Unit");
    let _ = writeln!(out, "  name: {name}");
    let _ = writeln!(out, "  store id: {}", layout::printable(&entry.id));
    let _ = writeln!(out, "  version: {version}");
    let _ = writeln!(
        out,
        "  active: {}{}",
        if manifest.active { "yes" } else { "no" },
        if entry.archived { " (archived)" } else { "" }
    );
    let _ = writeln!(
        out,
        "  archived: {}",
        if entry.archived { "yes" } else { "no" }
    );
    let present = fs::symlink_metadata(&entry.path)
        .map(|metadata| metadata.file_type().is_dir())
        .unwrap_or(false);
    let _ = writeln!(
        out,
        "  store state: {}",
        if present { "present" } else { "missing" }
    );
    match crate::store::verify::inspect(paths) {
        Ok(problems) => {
            let prefix = format!("STORE {} ", entry.id);
            let count = problems
                .iter()
                .filter(|problem| problem.starts_with(&prefix))
                .count();
            let _ = writeln!(
                out,
                "  integrity: {}",
                if count == 0 {
                    "ok".to_string()
                } else {
                    format!("{count} issue(s)")
                }
            );
        }
        Err(error) => {
            let _ = writeln!(out, "  integrity: unknown ({error:#})");
        }
    }
    let _ = writeln!(out, "  location: {}", entry.path.display());

    render_services(paths, entry, &mut out);
    render_software(paths, entry, &mut out);
    Ok(out)
}

fn render_services(paths: &Paths, entry: &StoreEntry, out: &mut String) {
    let manifest = &entry.manifest;
    let _ = writeln!(out);
    let _ = writeln!(out, "Services and host integration");
    let capability = manifest.runtime_capability.as_ref();
    match capability {
        Some(capability) => {
            if capability.services.is_empty() {
                let _ = writeln!(out, "  systemd units: none detected");
            } else {
                let _ = writeln!(out, "  systemd units:");
                let diagnostics = crate::store::systemd::manifest_unit_diagnostics(paths, entry);
                for target in &capability.services {
                    let Some(unit) = target.rsplit('/').next() else {
                        continue;
                    };
                    let logical = format!("/usr/local/lib/systemd/system/{unit}");
                    let integration = integration_status(paths, entry, &logical, target);
                    let (enabled, service) = if integration == "integrated" {
                        systemctl_states(paths, unit)
                    } else {
                        (
                            "unknown".to_string(),
                            "unknown (not integrated)".to_string(),
                        )
                    };
                    let _ = writeln!(out, "    - {}", layout::printable(unit));
                    let _ = writeln!(out, "      source: {}", layout::printable(target));
                    let _ = writeln!(
                        out,
                        "      host integration: {}{}",
                        integration,
                        if integration == "integrated" {
                            String::new()
                        } else {
                            format!(
                                " ({logical}; policy match: {})",
                                if host_integration::unit_belongs_to_manifest(
                                    &entry.manifest,
                                    target,
                                ) {
                                    "yes"
                                } else {
                                    "no"
                                }
                            )
                        }
                    );
                    let _ = writeln!(out, "      enabled: {enabled}");
                    let _ = writeln!(out, "      service: {service}");
                    for diagnostic in diagnostics.iter().filter(|diagnostic| {
                        diagnostic.unit == unit && (diagnostic.blocking || diagnostic.warning)
                    }) {
                        let _ = writeln!(
                            out,
                            "      compatibility: {}",
                            layout::printable(&diagnostic.render())
                        );
                    }
                }
            }
            if !capability.sysusers.is_empty() {
                let _ = writeln!(out, "  sysusers configs:");
                render_configs(
                    paths,
                    entry,
                    out,
                    &capability.sysusers,
                    "/usr/local/lib/sysusers.d",
                );
            }
            if !capability.tmpfiles.is_empty() {
                let _ = writeln!(out, "  tmpfiles configs:");
                render_configs(
                    paths,
                    entry,
                    out,
                    &capability.tmpfiles,
                    "/usr/local/lib/tmpfiles.d",
                );
            }
        }
        None => {
            let _ = writeln!(
                out,
                "  systemd units: unknown (runtime capability not recorded)"
            );
        }
    }
    let managed: Vec<_> = manifest
        .host_integration
        .iter()
        .filter(|entry| host_integration::is_managed_host_integration_path(&entry.path))
        .collect();
    if managed.is_empty() {
        let _ = writeln!(out, "  host integration records: none");
    } else {
        let _ = writeln!(out, "  host integration records:");
        for entry_host in managed {
            let _ = writeln!(
                out,
                "    {}: {}",
                layout::printable(&entry_host.path),
                if entry.archived {
                    archived_integration_status(paths, entry, entry_host)
                } else {
                    "recorded".to_string()
                }
            );
        }
    }
}

fn render_configs(
    paths: &Paths,
    entry: &StoreEntry,
    out: &mut String,
    targets: &[String],
    host_dir: &str,
) {
    for target in targets {
        let Some(file) = target.rsplit('/').next() else {
            continue;
        };
        let logical = format!("{host_dir}/{file}");
        let integration = integration_status(paths, entry, &logical, target);
        let _ = writeln!(
            out,
            "    - {}: integration {}, policy match {}",
            layout::printable(file),
            integration,
            if host_integration::config_belongs_to_manifest(&entry.manifest, target) {
                "yes"
            } else {
                "no"
            }
        );
    }
}

fn integration_status(paths: &Paths, entry: &StoreEntry, logical: &str, target: &str) -> String {
    let actual = paths.under_path(Path::new(logical));
    let recorded = entry
        .manifest
        .host_integration
        .iter()
        .any(|host| host.path == logical);
    let expected = entry.path.join(target.trim_start_matches('/'));
    match fs::symlink_metadata(&actual) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let Ok(link) = fs::read_link(&actual) else {
                return "anomaly (unreadable symlink)".into();
            };
            let canonical_expected = fs::canonicalize(&expected).ok();
            if link == expected || canonical_expected.as_deref() == Some(link.as_path()) {
                if recorded {
                    "integrated".into()
                } else {
                    "anomaly (unrecorded host link)".into()
                }
            } else if recorded {
                "anomaly (wrong target)".into()
            } else if link.starts_with(&entry.path) {
                "anomaly (unrecorded host link)".into()
            } else {
                "not integrated (host path occupied)".into()
            }
        }
        Ok(_) => {
            if recorded {
                "anomaly (not a symlink)".into()
            } else {
                "not integrated (host path occupied)".into()
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if recorded {
                "missing".into()
            } else {
                "not integrated".into()
            }
        }
        Err(error) => format!("unknown ({error})"),
    }
}

fn archived_integration_status(
    paths: &Paths,
    entry: &StoreEntry,
    host: &HostIntegrationEntry,
) -> String {
    let actual = paths.under_path(Path::new(&host.path));
    let old_active = entry
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .map(|dir| layout::active_store_path(paths, &entry.manifest.plan.metadata.name, dir));
    match fs::symlink_metadata(&actual) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let Ok(link) = fs::read_link(&actual) else {
                return "residual symlink (unreadable)".into();
            };
            if link.starts_with(&entry.path)
                || old_active
                    .as_ref()
                    .is_some_and(|active| link.starts_with(active))
            {
                "residual (points into archived store)".into()
            } else {
                "recorded (host path owned by another target)".into()
            }
        }
        Ok(_) => "recorded (host path is not a Portalis symlink)".into(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => "released".into(),
        Err(error) => format!("unknown ({error})"),
    }
}

fn systemctl_states(paths: &Paths, unit: &str) -> (String, String) {
    if paths.root != Path::new("/") {
        return (
            "unknown".into(),
            "unknown (host state not queried for non-live root)".into(),
        );
    }
    let Some(systemctl) = crate::util::trusted_program("systemctl") else {
        return ("unknown".into(), "unknown (systemctl unavailable)".into());
    };
    let query = |argument: &str| -> Option<std::process::Output> {
        Command::new(&systemctl)
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .args([argument, unit])
            .output()
            .ok()
    };
    let enabled = match query("is-enabled") {
        Some(output) => {
            let raw = String::from_utf8_lossy(&output.stdout)
                .trim()
                .lines()
                .next()
                .unwrap_or_default()
                .to_string();
            match raw.as_str() {
                "enabled" | "enabled-runtime" => "enabled".to_string(),
                "disabled" | "masked" | "masked-runtime" => "disabled".to_string(),
                "static" => "disabled (static)".to_string(),
                "indirect" => "disabled (indirect)".to_string(),
                "generated" => "disabled (generated)".to_string(),
                "transient" => "disabled (transient)".to_string(),
                "alias" => "disabled (alias)".to_string(),
                "not-found" => "disabled (not found)".to_string(),
                _ => "unknown".to_string(),
            }
        }
        None => "unknown".into(),
    };
    let service = match query("is-active") {
        Some(output) => {
            let raw = String::from_utf8_lossy(&output.stdout)
                .trim()
                .lines()
                .next()
                .unwrap_or_default()
                .to_string();
            match raw.as_str() {
                "active" => "running".to_string(),
                "inactive" => "stopped".to_string(),
                "failed" => "failed".to_string(),
                "activating" | "deactivating" | "reloading" | "refreshing" => {
                    format!("unknown ({raw})")
                }
                _ => "unknown".to_string(),
            }
        }
        None => "unknown".into(),
    };
    (enabled, service)
}

fn render_software(paths: &Paths, entry: &StoreEntry, out: &mut String) {
    let manifest = &entry.manifest;
    let plan = &manifest.plan;
    let _ = writeln!(out);
    let _ = writeln!(out, "Software");
    let _ = writeln!(
        out,
        "  software: {} {}",
        layout::printable(&plan.metadata.name),
        layout::printable(&plan.metadata.version)
    );
    let formats: Vec<String> = plan
        .package_lifecycle
        .iter()
        .map(|lifecycle| format_name(lifecycle.format).to_string())
        .collect();
    let format = if formats.is_empty() {
        "unknown".to_string()
    } else {
        formats.join(", ")
    };
    let _ = writeln!(
        out,
        "  source archive sha256: {}",
        layout::printable(&manifest.archive_sha256)
    );
    let _ = writeln!(out, "  package format: {format}");
    let _ = writeln!(
        out,
        "  declared dependencies: {}",
        if plan.metadata.depends.is_empty() {
            "(none)".to_string()
        } else {
            layout::printable(
                &plan
                    .metadata
                    .depends
                    .iter()
                    .map(format_dependency)
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        }
    );
    let _ = writeln!(
        out,
        "  bundled dependency packages: {}",
        if plan.packages.is_empty() {
            "(none)".to_string()
        } else {
            layout::printable(
                &plan
                    .packages
                    .iter()
                    .map(|package| format!("{} {}", package.name, package.version))
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        }
    );
    if !plan.missing.is_empty() {
        let _ = writeln!(
            out,
            "  unresolved dependencies: {}",
            layout::printable(
                &plan
                    .missing
                    .iter()
                    .map(|missing| format!(
                        "{} (required by {})",
                        missing.package, missing.required_by
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        );
    }
    let commands = layout::launcher_commands(manifest);
    let _ = writeln!(
        out,
        "  commands: {}",
        if commands.is_empty() {
            "(none)".to_string()
        } else {
            layout::printable(&commands.join(", "))
        }
    );
    let lifecycle: Vec<String> = plan
        .package_lifecycle
        .iter()
        .map(|lifecycle| {
            format!(
                "{} {} ({} script(s), {} trigger(s))",
                format_name(lifecycle.format),
                layout::printable(&lifecycle.name),
                lifecycle.scripts.len(),
                lifecycle.triggers.len()
            )
        })
        .collect();
    let _ = writeln!(
        out,
        "  package lifecycle: {}",
        if lifecycle.is_empty() {
            "(none)".to_string()
        } else {
            lifecycle.join("; ")
        }
    );
    let _ = writeln!(out, "  plan entries: {}", plan.entries.len());
    match fs::metadata(entry.path.join("manifest.json")).and_then(|metadata| metadata.modified()) {
        Ok(time) => {
            let _ = writeln!(
                out,
                "  install time: not recorded; manifest last modified {}",
                format_time(time)
            );
        }
        Err(error) => {
            let _ = writeln!(
                out,
                "  install time: not recorded; manifest timestamp unavailable ({error})"
            );
        }
    }
    render_database(
        paths,
        &plan.metadata.name,
        &plan.metadata.version,
        &entry.id,
        out,
    );
}

fn format_dependency(dependency: &Dependency) -> String {
    dependency
        .alternatives
        .iter()
        .map(|alternative| {
            let mut text = alternative.package.clone();
            if let Some(constraint) = &alternative.constraint {
                let operator = match constraint.op {
                    VersionOp::StrictlyBefore => "<<",
                    VersionOp::BeforeOrEqual => "<=",
                    VersionOp::Exactly => "=",
                    VersionOp::AfterOrEqual => ">=",
                    VersionOp::StrictlyAfter => ">>",
                };
                let _ = write!(text, " {operator} {}", constraint.version);
            }
            if !alternative.architectures.is_empty() {
                let _ = write!(text, " [{}]", alternative.architectures.join(" "));
            }
            if !alternative.profiles.is_empty() {
                let _ = write!(text, " <{}>", alternative.profiles.join(" "));
            }
            text
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

fn format_name(format: PackageFormat) -> &'static str {
    match format {
        PackageFormat::Debian => "Debian",
        PackageFormat::Rpm => "RPM",
        PackageFormat::Arch => "Arch",
        PackageFormat::Alpine => "Alpine",
    }
}

fn render_database(paths: &Paths, name: &str, version: &str, id: &str, out: &mut String) {
    let db = paths.db_file();
    if !db.exists() {
        let _ = writeln!(out, "  database: not available (database file is missing)");
        return;
    }
    let connection = match Connection::open_with_flags(
        &db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(connection) => connection,
        Err(error) => {
            let _ = writeln!(out, "  database: unavailable ({error})");
            return;
        }
    };
    let _ = connection.busy_timeout(std::time::Duration::from_secs(1));
    let profile: Option<(String, String, String)> = connection
        .query_row(
            "SELECT profile, host_support, store_support FROM software_profiles \
             WHERE name = ?1 AND version = ?2",
            rusqlite::params![name, version],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .unwrap_or_else(|error| {
            let _ = writeln!(out, "  database profile: unavailable ({error})");
            None
        });
    match profile {
        Some((profile, host_support, store_support)) => {
            let parsed: Option<serde_json::Value> = serde_json::from_str(&profile).ok();
            let commands = parsed
                .as_ref()
                .and_then(|value| value.get("commands"))
                .and_then(|value| value.as_array())
                .map(|value| value.len())
                .unwrap_or(0);
            let services = parsed
                .as_ref()
                .and_then(|value| value.get("services"))
                .and_then(|value| value.as_array())
                .map(|value| value.len())
                .unwrap_or(0);
            let _ = writeln!(
                out,
                "  database profile: recorded (commands={commands}, services={services}, host_support={host_support}, store_support={store_support})"
            );
        }
        None => {
            let _ = writeln!(out, "  database profile: not recorded for this version");
        }
    }
    let mut statement = match connection
        .prepare("SELECT unit, mode FROM services WHERE name = ?1 AND version = ?2 ORDER BY unit")
    {
        Ok(statement) => statement,
        Err(error) => {
            let _ = writeln!(out, "  database services: unavailable ({error})");
            return;
        }
    };
    let rows = statement.query_map(rusqlite::params![name, version], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    });
    match rows {
        Ok(rows) => {
            let services: Vec<_> = rows.flatten().collect();
            if services.is_empty() {
                let _ = writeln!(out, "  database services: none recorded");
            } else {
                let _ = writeln!(
                    out,
                    "  database services: {}",
                    services
                        .iter()
                        .map(|(unit, mode)| format!("{unit} (mode={mode})"))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
        Err(error) => {
            let _ = writeln!(out, "  database services: unavailable ({error})");
        }
    }
    match connection
        .query_row(
            "SELECT 1 FROM stores WHERE id = ?1",
            rusqlite::params![id],
            |_| Ok(()),
        )
        .optional()
    {
        Ok(Some(())) => {
            let _ = writeln!(out, "  database store record: present");
        }
        Ok(None) => {
            let _ = writeln!(out, "  database store record: not recorded");
        }
        Err(error) => {
            let _ = writeln!(out, "  database store record: unavailable ({error})");
        }
    }
}

fn format_time(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as libc::time_t)
        .unwrap_or(0);
    // Safety: zeroed gives localtime_r a tm to fill.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // Safety: localtime_r writes into the provided tm for the epoch value.
    if unsafe { libc::localtime_r(&seconds, &mut tm) }.is_null() {
        return format!("unix:{seconds}");
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

#[cfg(test)]
mod tests;
