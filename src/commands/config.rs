//! Read-only view of the current store unit.

use anyhow::Result;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::paths::Paths;
use crate::store::depends::{Dependency, VersionOp};
use crate::store::layout::{self, StoreEntry};
use crate::store::lifecycle::PackageFormat;

enum Selection {
    Unit(Box<StoreEntry>),
    NoUnit,
    Ambiguous(Vec<String>),
    Unreadable,
}

pub(crate) fn run(paths: &Paths) -> Result<()> {
    let active_ids = crate::profile::active_store_ids(paths).unwrap_or_default();
    let active = match layout::list_entries(paths) {
        Ok(entries) => entries
            .into_iter()
            .filter(|entry| active_ids.contains(&entry.id))
            .collect::<Vec<_>>(),
        Err(_) => match layout::list_active_entries(paths) {
            Ok(entries) => entries,
            Err(error) => {
                crate::say!(
                    "cannot determine the current unit: reading active stores failed: {error:#}"
                );
                return Ok(());
            }
        },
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
        Selection::NoUnit => crate::say!("no current unit: no active store is installed"),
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
    if entries.len() == 1 {
        return Ok(Selection::Unit(Box::new(entries[0].clone())));
    }
    if entries.len() > 1 {
        return Ok(Selection::Ambiguous(
            entries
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
    let active_ids = crate::profile::active_store_ids(paths)?;
    let _ = writeln!(
        out,
        "  active: {}",
        if active_ids.contains(&entry.id) {
            "yes"
        } else {
            "no"
        }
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
    render_software(entry, &mut out);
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
                for target in &capability.services {
                    let Some(unit) = target.rsplit('/').next() else {
                        continue;
                    };
                    let (enabled, service) = systemctl_states(paths, unit);
                    let _ = writeln!(out, "    - {}", layout::printable(unit));
                    let _ = writeln!(out, "      source: {}", layout::printable(target));
                    let _ = writeln!(out, "      host integration: profile");
                    let _ = writeln!(out, "      enabled: {enabled}");
                    let _ = writeln!(out, "      service: {service}");
                }
            }
            if !capability.sysusers.is_empty() {
                let _ = writeln!(out, "  sysusers configs:");
                render_configs(out, &capability.sysusers, "/usr/local/lib/sysusers.d");
            }
            if !capability.tmpfiles.is_empty() {
                let _ = writeln!(out, "  tmpfiles configs:");
                render_configs(out, &capability.tmpfiles, "/usr/local/lib/tmpfiles.d");
            }
        }
        None => {
            let _ = writeln!(
                out,
                "  systemd units: unknown (runtime capability not recorded)"
            );
        }
    }
}

fn render_configs(out: &mut String, targets: &[String], host_dir: &str) {
    for target in targets {
        let Some(file) = target.rsplit('/').next() else {
            continue;
        };
        let _ = writeln!(
            out,
            "    - {}: {} (source={host_dir})",
            layout::printable(file),
            layout::printable(target)
        );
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

fn render_software(entry: &StoreEntry, out: &mut String) {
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

fn format_time(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as libc::c_long)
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
