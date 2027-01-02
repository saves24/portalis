//! Software information rendering helpers.

use super::*;

pub(super) fn render_software(entry: &StoreEntry, out: &mut String) {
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

pub(super) fn format_dependency(dependency: &Dependency) -> String {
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

pub(super) fn format_name(format: PackageFormat) -> &'static str {
    match format {
        PackageFormat::Deb => "Debian",
        PackageFormat::Rpm => "RPM",
        PackageFormat::Arch => "Arch",
    }
}

pub(super) fn format_time(time: SystemTime) -> String {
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
