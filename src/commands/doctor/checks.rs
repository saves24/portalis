use super::Report;
use crate::db::Db;
use crate::paths::Paths;
use std::fs;

/// Compares daemon software version against the CLI's actual version.
pub(super) fn daemon_version_matches(status_version: &str) -> bool {
    status_version.trim() == env!("CARGO_PKG_VERSION")
}

/// True when the error chain from a portalisd request indicates the daemon
/// was busy (EAGAIN/EWOULDBLOCK) or the request timed out.
fn is_portalisd_busy(error: &anyhow::Error) -> bool {
    error.chain().any(|source| {
        if let Some(io_error) = source.downcast_ref::<std::io::Error>() {
            matches!(
                io_error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) || io_error.raw_os_error() == Some(libc::EAGAIN)
                || io_error.raw_os_error() == Some(libc::EWOULDBLOCK)
        } else {
            false
        }
    })
}

/// Reports portalisd daemon status and verification, falling back to a
/// read-only local scan when the daemon is unavailable or busy.
pub(super) fn check_portalisd(paths: &Paths, report: &mut Report) {
    let mut portalisd_running = false;
    let mut portalisd_version_matches = true;
    match crate::portalisd::client::status(paths, std::time::Duration::from_millis(200)) {
        Ok(status) => {
            portalisd_running = true;
            if !daemon_version_matches(&status.version) {
                portalisd_version_matches = false;
                report.warn(
                    "portalisd",
                    format!(
                        "daemon version {} differs from CLI {}; running local read-only verification",
                        status.version.trim(),
                        env!("CARGO_PKG_VERSION")
                    ),
                );
            }
            say!(
                "portalisd: running {} (pid {})\n",
                status.version,
                status.pid
            );
            if let Some(runtime) = status.runtime.as_ref() {
                if let Some(problem) = &runtime.problem {
                    say!("portalisd runtime: {problem}\n");
                }
            }
            if let Some(inspection) = status.inspection.as_ref() {
                if inspection.busy {
                    say!(
                        "portalisd inspection: busy (last result {}) checked at {}\n",
                        if inspection.healthy {
                            "healthy"
                        } else {
                            "unhealthy"
                        },
                        crate::clock::date_time_at(inspection.checked_at)
                    );
                } else {
                    say!(
                        "portalisd inspection: {} ({}) checked at {}\n",
                        inspection.state,
                        if inspection.healthy {
                            "healthy"
                        } else {
                            "unhealthy"
                        },
                        crate::clock::date_time_at(inspection.checked_at)
                    );
                }
                for problem in &inspection.problems {
                    say!("portalisd anomaly: {problem}\n");
                }
            } else if let Some(integrity) = status.integrity.as_deref() {
                say!("portalisd integrity: {integrity}\n");
            }
        }
        Err(error) => {
            if is_portalisd_busy(&error) {
                say!("portalisd is busy; running a local scan\n");
            } else {
                say!("portalisd: not running\n");
                report.warn(
                    "portalisd",
                    "daemon is not running; continuous integrity monitoring is inactive",
                );
            }
        }
    }
    let mut portalisd_verified = false;
    // Version mismatch: skip daemon verify, fall through to local inspection.
    if portalisd_version_matches {
        match crate::portalisd::client::verify(paths, std::time::Duration::from_secs(30)) {
            Ok(verify_report) => {
                portalisd_verified = true;
                if verify_report.busy {
                    portalisd_verified = false;
                    report.warn(
                    "portalisd",
                    "write transaction in progress; portalisd verification skipped, running read-only local scan",
                );
                } else {
                    let mut seen = std::collections::BTreeSet::new();
                    if verify_report.needs_reinstall {
                        seen.insert("data root requires reinstall".to_string());
                        report.fail("portalisd", "data root requires reinstall");
                    }
                    for problem in verify_report.problems {
                        if seen.insert(problem.clone()) {
                            report.fail("portalisd", problem);
                        }
                    }
                }
            }
            Err(error) => {
                if portalisd_running {
                    if is_portalisd_busy(&error) {
                        report.warn("portalisd", "portalisd is busy; running a local scan");
                    } else {
                        report.warn(
                            "portalisd",
                            format!("verification request failed; running local scan: {error:#}"),
                        );
                    }
                }
            }
        }
    }
    if !portalisd_verified {
        match crate::store::verify::inspect(paths) {
            Ok(problems) => {
                let mut seen = std::collections::BTreeSet::new();
                for problem in problems {
                    if seen.insert(problem.clone()) {
                        report.fail("integrity", problem);
                    }
                }
            }
            Err(error) => report.fail("integrity", format!("{error:#}")),
        }
    }
}

pub(super) fn check_layout(paths: &Paths, report: &mut Report) {
    let directories = [
        ("data root", paths.data_root()),
        ("state", paths.state_dir()),
        ("database", paths.db_dir()),
        ("backup", paths.backup_root()),
        ("stores", paths.stores_dir()),
        ("runtime", paths.runtime_dir()),
        ("host dependencies", paths.host_deps_dir()),
        ("journals", paths.journals_dir()),
        ("build logs", paths.logs()),
        ("store", paths.store()),
    ];
    let mut missing = Vec::new();
    for (label, path) in directories {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let supported_backup = label == "backup"
                    && fs::metadata(&path)
                        .map(|meta| meta.is_dir())
                        .unwrap_or(false);
                if !supported_backup {
                    report.fail(label, format!("{} is a symbolic link", path.display()));
                }
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => report.fail(label, format!("{} is not a directory", path.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(label.to_string());
            }
            Err(error) => report.fail(label, format!("{error}")),
        }
    }
    if missing.is_empty() {
        report.ok("layout", "directories present");
    } else {
        report.warn("layout", format!("missing: {}", missing.join(", ")));
    }
}

pub(super) fn check_runtime(paths: &Paths, report: &mut Report) {
    let scope = if paths.is_user() { "user" } else { "system" };
    match crate::runtime::backend::status_for(paths) {
        Ok(Some(selection)) => {
            let detail = format!(
                "{scope} scope: pstratum at {} ({})",
                selection.path.display(),
                selection.version_text()
            );
            report.ok("runtime", detail);
        }
        Ok(None) if paths.is_user() => {
            let runtime = paths.pstratum();
            let source = paths.pstratum_source();
            let looked = if source == runtime {
                runtime.display().to_string()
            } else {
                format!("{} and {}", runtime.display(), source.display())
            };
            report.info(
                "runtime",
                format!(
                    "user scope: no user pstratum configured; system /portalis/runtime/pstratum is not used (looked for {looked})"
                ),
            );
        }
        Ok(None) => report.fail(
            "runtime",
            format!(
                "system scope: pstratum is missing (looked for {})",
                paths.pstratum().display()
            ),
        ),
        Err(error) => report.fail("runtime", format!("{scope} scope: {error:#}")),
    }
}

pub(super) fn check_stores(paths: &Paths, report: &mut Report) {
    match crate::store::layout::list_entries(paths) {
        Ok(entries) => {
            let active_ids = match crate::profile::active_store_ids(paths) {
                Ok(ids) => ids,
                Err(error) => {
                    crate::util::warn(format_args!("active store ids: {error}"));
                    Default::default()
                }
            };
            let active = entries
                .iter()
                .filter(|entry| active_ids.contains(&entry.id))
                .count();
            let detail = format!(
                "{} store(s), {} active profile member(s)",
                entries.len(),
                active
            );
            report.ok("stores", detail);
            for problem in crate::store::layout::store_manifest_problems(paths) {
                report.fail("stores", problem);
            }
        }
        Err(error) => report.fail("stores", format!("{error:#}")),
    }
}

/// Estimates inactive stores that `clean --yes` could reclaim (read-only).
pub(super) fn check_reclaimable(paths: &Paths, report: &mut Report) {
    let plan = match crate::store::gc::plan(paths) {
        Ok(plan) => plan,
        Err(error) => {
            report.warn(
                "reclaimable",
                format!("cannot compute reclaimable plan: {error:#}"),
            );
            return;
        }
    };
    let candidates = plan.inactive;
    let caches = plan.build_cache;
    let mut inactive = 0usize;
    let mut bytes = 0u64;
    for entry in &candidates.reclaimable {
        inactive += 1;
        bytes = bytes.saturating_add(
            walkdir::WalkDir::new(&entry.path)
                .follow_links(false)
                .into_iter()
                .flatten()
                .filter_map(|item| item.metadata().ok())
                .filter(|meta| meta.is_file())
                .map(|meta| meta.len())
                .sum::<u64>(),
        );
    }
    let mut cache_count = 0usize;
    for path in &caches.reclaimable {
        cache_count += 1;
        bytes = bytes.saturating_add(
            walkdir::WalkDir::new(path)
                .follow_links(false)
                .into_iter()
                .flatten()
                .filter_map(|item| item.metadata().ok())
                .filter(|meta| meta.is_file())
                .map(|meta| meta.len())
                .sum::<u64>(),
        );
    }
    let human = if bytes >= 1 << 30 {
        format!("{:.1} GiB", bytes as f64 / (1u64 << 30) as f64)
    } else {
        format!("{:.1} MiB", bytes as f64 / (1u64 << 20) as f64)
    };
    let mut detail = format!(
        "{inactive} inactive store(s), {cache_count} build cache(s), {human} reclaimable (clean --yes to remove)"
    );
    let in_use = candidates.in_use.len() + caches.in_use.len();
    if in_use > 0 {
        detail.push_str(&format!("; {in_use} in use (skipped)"));
    }
    report.ok("reclaimable", detail);
}

pub(super) fn check_run_records(paths: &Paths, report: &mut Report) {
    use crate::store::runtime_status;
    let records = match runtime_status::run_records(paths) {
        Ok(records) => records,
        Err(error) => {
            report.fail("run records", format!("{error:#}"));
            return;
        }
    };
    if records.is_empty() {
        report.ok("run records", "none");
        return;
    }
    let mut stale_count = 0usize;
    for (path, record) in &records {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        if let Some(reason) = runtime_status::stale_reason(record) {
            stale_count += 1;
            report.warn("runtime", format!("stale {name}: {reason}"));
        } else if record.state == "failed" {
            report.warn(
                "runtime",
                format!(
                    "failed {name}: {}",
                    record.reason.as_deref().unwrap_or("unknown")
                ),
            );
        } else if record.state == "running" || record.state == "stopped" {
            report.ok(
                "runtime",
                format!(
                    "{} {}",
                    runtime_status::display_state(record),
                    runtime_status::summary(record)
                ),
            );
        }
    }
    if stale_count > 0 {
        report.warn(
            "run records",
            format!(
                "{} record(s), {} stale; run `clean --yes` to remove stale records",
                records.len(),
                stale_count
            ),
        );
    } else {
        report.ok(
            "run records",
            format!("{} record(s), 0 stale", records.len()),
        );
    }
}

pub(super) fn check_sandbox(_paths: &Paths, report: &mut Report) {
    let bwrap = crate::util::trusted_program("bwrap");
    let landlock = crate::landlock::available();
    match bwrap {
        Some(path) => report.ok("bubblewrap", path.display()),
        None if landlock => report.warn("bubblewrap", "missing; Landlock fallback is available"),
        None => report.fail("bubblewrap", "missing; no confinement is available"),
    }
    if landlock {
        match crate::landlock::describe() {
            Ok(description) => report.ok("landlock", description),
            Err(error) => report.fail("landlock", format!("{error:#}")),
        }
    } else {
        report.warn("landlock", "not available");
    }
}

pub(super) fn check_disk(paths: &Paths, report: &mut Report) {
    match crate::util::free_bytes(&paths.root) {
        Some(bytes) if bytes < 512 * 1024 * 1024 => {
            report.warn(
                "disk",
                format!("only {} free", crate::util::human_size(bytes)),
            );
        }
        Some(bytes) => report.ok("disk", format!("{} free", crate::util::human_size(bytes))),
        None => report.warn(
            "disk",
            format!("cannot read free space for {}", paths.root.display()),
        ),
    }
}

pub(super) fn check_profiles(paths: &Paths, report: &mut Report) {
    let profiles = match crate::profile::inspect(paths) {
        Ok(profiles) => profiles,
        Err(error) => {
            report.fail("profile", format!("profile inspection failed: {error:#}"));
            report.fail("profiles", format!("{error:#}"));
            return;
        }
    };
    for profile in &profiles {
        for problem in &profile.problems {
            report.fail("profile", format!("profile {}: {problem}", profile.profile));
        }
    }
    if profiles.is_empty() {
        report.ok("profiles", "none");
        return;
    }
    for profile in profiles {
        let label = format!("profile {}", profile.profile);
        let pending_marker = paths
            .data_root()
            .join("profiles")
            .join(&profile.profile)
            .join("host-sync-pending");
        if fs::symlink_metadata(&pending_marker).is_ok() {
            report.warn(
                &label,
                "host sync pending after a failed install; run any profile command to retry",
            );
        }
        let var_dir_state = paths
            .data_root()
            .join("profiles")
            .join(&profile.profile)
            .join("var-dirs.json");
        match crate::profile::read_skipped(&var_dir_state) {
            Ok(skipped) if !skipped.is_empty() => {
                report.warn(
                    &label,
                    format!("skipped /var directories: {}", skipped.join(", ")),
                );
            }
            Ok(_) => {}
            Err(error) => {
                report.warn(&label, format!("cannot read var-dirs state: {error}"));
            }
        }
        for warning in profile.warnings {
            report.warn(&label, warning);
        }
        for info in profile.infos {
            report.info(&label, info);
        }
        if profile.problems.is_empty() {
            match profile.generation {
                Some(generation) => report.ok(&label, format!("generation {generation}")),
                None => report.ok(&label, "no active generation"),
            }
        } else {
            for problem in profile.problems {
                report.fail(&label, problem);
            }
        }
    }
}

pub(super) fn check_database(db: &Db, report: &mut Report) {
    match db
        .conn
        .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
    {
        Ok(result) if result == "ok" => report.ok("database integrity", "ok"),
        Ok(result) => report.fail("database integrity", result),
        Err(error) => report.fail("database integrity", format!("{error}")),
    }
}
