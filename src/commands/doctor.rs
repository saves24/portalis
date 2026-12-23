//! Read-only diagnosis of the database, layout, stores and sandbox.

use crate::db::{self, Db};
use crate::paths::Paths;
use anyhow::{bail, Result};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

#[derive(Default)]
struct Report {
    warnings: usize,
    errors: usize,
}

impl Report {
    fn ok(&self, label: &str, detail: impl std::fmt::Display) {
        say!("[ OK ] {label:<24} {detail}");
    }

    fn warn(&mut self, label: &str, detail: impl std::fmt::Display) {
        self.warnings += 1;
        say!("[WARN] {label:<24} {detail}");
    }

    fn fail(&mut self, label: &str, detail: impl std::fmt::Display) {
        self.errors += 1;
        say!("[FAIL] {label:<24} {detail}");
    }

    fn finish(&self) -> Result<()> {
        say!(
            "\nResult: {} warning(s), {} error(s)",
            self.warnings,
            self.errors
        );
        if self.errors > 0 {
            bail!("doctor found {} error(s)", self.errors);
        }
        Ok(())
    }
}

/// Reports system and package-manager health without modifying anything.
pub(crate) fn doctor(paths: &Paths) -> Result<()> {
    let mut report = Report::default();
    if paths.is_user() {
        return doctor_user(paths, &mut report);
    }
    say!("Portalis Doctor\n");

    let mut portalisd_running = false;
    match crate::portalisd::client::status(paths, std::time::Duration::from_millis(200)) {
        Ok(status) => {
            portalisd_running = true;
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
            if let Some(integrity) = status.integrity.as_deref() {
                say!("portalisd integrity: {integrity}\n");
            }
        }
        Err(_) => say!("portalisd: not running\n"),
    }
    let mut portalisd_verified = false;
    match crate::portalisd::client::verify(paths, std::time::Duration::from_secs(10)) {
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
                for problem in verify_report.problems {
                    if seen.insert(problem.clone()) {
                        report.fail("portalisd", problem);
                    }
                }
            }
        }
        Err(error) => {
            if portalisd_running {
                report.warn(
                    "portalisd",
                    format!("verification request failed; running local scan: {error:#}"),
                );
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

    check_layout(paths, &mut report);
    check_runtime(&mut report);
    check_stores(paths, &mut report);
    check_run_records(paths, &mut report);
    check_application_groups(paths, &mut report);
    check_systemd(paths, &mut report);
    check_sandbox(paths, &mut report);
    check_disk(paths, &mut report);

    let db = match Db::open(paths, db::Access::Read) {
        Ok(db) => {
            report.ok("database", paths.db_file().display());
            Some(db)
        }
        Err(_error) if !paths.db_file().exists() => {
            report.warn("database", "no package database yet");
            None
        }
        Err(error) => {
            report.fail("database", format!("{error:#}"));
            None
        }
    };

    if let Some(db) = &db {
        check_database(db, &mut report);
    }

    report.finish()
}

fn check_layout(paths: &Paths, report: &mut Report) {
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

fn check_systemd(paths: &Paths, report: &mut Report) {
    let entries = match crate::store::layout::list_entries(paths) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    let mut seen = std::collections::BTreeSet::new();
    for entry in entries {
        for diagnostic in crate::store::systemd::manifest_unit_diagnostics(paths, &entry) {
            if !(diagnostic.blocking || diagnostic.warning) {
                continue;
            }
            let message = diagnostic.render();
            if seen.insert(message.clone()) {
                report.warn("systemd", message);
            }
        }
    }
}

fn check_runtime(report: &mut Report) {
    match crate::runtime::backend::status() {
        Ok(Some(selection)) => {
            let detail = format!(
                "pstratum at {} ({})",
                selection.path.display(),
                selection.version_text()
            );
            report.ok("runtime", detail);
        }
        Ok(None) => report.fail("runtime", "pstratum is missing"),
        Err(error) => report.fail("runtime", format!("{error:#}")),
    }
}

fn check_stores(paths: &Paths, report: &mut Report) {
    match crate::store::layout::list_entries(paths) {
        Ok(entries) => {
            let archived = entries.iter().filter(|entry| entry.archived).count();
            let mut pending = 0usize;
            let mut failed = 0usize;
            let mut unsupported = 0usize;
            let mut labels = Vec::new();
            for entry in entries.iter().filter(|entry| !entry.archived) {
                match crate::store::host_status::status(paths, entry) {
                    crate::store::host_status::HostStatus::Pending(items) => {
                        pending += 1;
                        labels.push(format!(
                            "{} pending",
                            crate::store::layout::selector(
                                &entry.manifest.plan.metadata.name,
                                &entry.id
                            )
                        ));
                        let _ = items;
                    }
                    crate::store::host_status::HostStatus::Failed(items) => {
                        failed += 1;
                        labels.push(format!(
                            "{} failed ({})",
                            crate::store::layout::selector(
                                &entry.manifest.plan.metadata.name,
                                &entry.id
                            ),
                            items.join(", ")
                        ));
                    }
                    crate::store::host_status::HostStatus::Unsupported(items) => {
                        unsupported += 1;
                        labels.push(format!(
                            "{} unsupported ({})",
                            crate::store::layout::selector(
                                &entry.manifest.plan.metadata.name,
                                &entry.id
                            ),
                            items.join(", ")
                        ));
                    }
                    _ => {}
                }
            }
            let problems = pending + failed + unsupported;
            let mut detail = format!(
                "{} store(s), {} archived, {} pending, {} failed, {} unsupported host integration",
                entries.len(),
                archived,
                pending,
                failed,
                unsupported
            );
            if !labels.is_empty() {
                detail.push_str(": ");
                detail.push_str(
                    &labels
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", "),
                );
                if labels.len() > 3 {
                    detail.push_str(&format!(", +{}", labels.len() - 3));
                }
            }
            if problems > 0 {
                report.warn("stores", detail);
            } else {
                report.ok("stores", detail);
            }
            for problem in crate::store::layout::store_manifest_problems(paths) {
                report.fail("stores", problem);
            }
        }
        Err(error) => report.fail("stores", format!("{error:#}")),
    }
}

fn check_run_records(paths: &Paths, report: &mut Report) {
    use crate::runtime::protocol;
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
        if let Some(reason) = protocol::stale_reason(record) {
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
                format!("{} {}", runtime_status::display_state(record), runtime_status::summary(record)),
            );
        }
    }
    if stale_count > 0 {
        report.warn(
            "run records",
            format!("{} record(s), {} stale; run `clean --yes` to remove stale records", records.len(), stale_count),
        );
    } else {
        report.ok("run records", format!("{} record(s), 0 stale", records.len()));
    }
}

fn check_sandbox(_paths: &Paths, report: &mut Report) {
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

fn check_disk(paths: &Paths, report: &mut Report) {
    match free_bytes(&paths.root) {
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

fn check_application_groups(paths: &Paths, report: &mut Report) {
    for problem in crate::group::integrity_problems(paths) {
        report.fail("application group", problem);
    }
    let groups = match crate::group::inspect(paths) {
        Ok(groups) => groups,
        Err(error) => {
            report.fail("application groups", format!("{error:#}"));
            return;
        }
    };
    if groups.is_empty() {
        report.ok("application groups", "none");
        return;
    }
    for group in groups {
        let label = format!("group {}", group.group);
        if !group.unit_problems.is_empty() {
            report.fail(
                &label,
                format!(
                    "{} unit/integrity: {}",
                    group.summary(),
                    group.unit_problems.join("; ")
                ),
            );
        } else if !group.conflicts.is_empty() {
            report.fail(
                &label,
                format!(
                    "{} conflicts: {}",
                    group.summary(),
                    group.conflicts.join("; ")
                ),
            );
        } else if group.startup_allowed {
            report.ok(&label, group.summary());
        } else {
            report.warn(&label, group.summary());
        }
    }
}

fn check_database(db: &Db, report: &mut Report) {
    match db
        .conn
        .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
    {
        Ok(result) if result == "ok" => report.ok("database integrity", "ok"),
        Ok(result) => report.fail("database integrity", result),
        Err(error) => report.fail("database integrity", format!("{error}")),
    }
}

fn free_bytes(path: &Path) -> Option<u64> {
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    // Safety: a zeroed statvfs is a valid buffer for statvfs to initialize.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // Safety: path is a valid NUL-terminated path and stat is writable.
    if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    Some((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}


fn doctor_user(paths: &Paths, report: &mut Report) -> Result<()> {
    say!("Portalis Doctor (user scope)\n");
    say!("scope: user ({})\n", paths.display_root().display());
    check_layout(paths, report);
    if paths.is_initialized() {
        report.ok("initialization", "user layout marker present");
    } else {
        report.warn("initialization", "user layout is not initialized; run a write command such as install");
    }
    match crate::runtime::backend::status_for(paths) {
        Ok(Some(selection)) => {
            report.ok(
                "runtime",
                format!("pstratum at {} ({})", selection.path.display(), selection.version_text()),
            );
        }
        Ok(None) => report.fail(
            "runtime",
            format!(
                "pstratum not found (looked for {} and {})",
                paths.pstratum().display(),
                paths.pstratum_source().display()
            ),
        ),
        Err(error) => report.fail("runtime", format!("{error:#}")),
    }
    check_stores(paths, report);
    check_run_records(paths, report);
    check_disk(paths, report);
    match Db::open(paths, db::Access::Read) {
        Ok(db) => {
            report.ok("database", paths.db_file().display());
            check_database(&db, report);
        }
        Err(_) if !paths.db_file().exists() => {
            report.warn("database", "no user package database yet");
        }
        Err(error) => report.fail("database", format!("{error:#}")),
    }
    check_user_capabilities(report);
    report.finish()
}

fn check_user_capabilities(report: &mut Report) {
    let seccomp = std::fs::read_to_string("/proc/sys/kernel/seccomp/actions_avail")
        .map(|text| !text.trim().is_empty())
        .unwrap_or(false)
        || std::fs::read_to_string("/proc/self/status")
            .map(|text| text.lines().any(|line| line.starts_with("Seccomp:")))
            .unwrap_or(false);
    if seccomp {
        report.ok("seccomp", "kernel support detected (not enabled in phase 1)");
    } else {
        report.warn("seccomp", "not detected");
    }

    let landlock = unsafe {
        libc::syscall(444 as libc::c_long, std::ptr::null::<libc::c_void>(), 0usize, 1usize)
    };
    if landlock >= 1 {
        report.ok("landlock", format!("ABI {landlock} detected (not enabled in phase 1)"));
    } else {
        report.warn("landlock", "not detected or disabled");
    }

    let userns = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone")
        .ok()
        .map(|value| value.trim() == "1")
        .unwrap_or_else(|| {
            std::fs::read_to_string("/proc/sys/user/max_user_namespaces")
                .ok()
                .and_then(|value| value.trim().parse::<u64>().ok())
                .map(|value| value > 0)
                .unwrap_or(false)
        });
    if userns {
        report.ok("user_namespaces", "available (not enabled in phase 1)");
    } else {
        report.warn("user_namespaces", "unavailable or restricted");
    }

    if Path::new("/sys/fs/cgroup/cgroup.controllers").is_file() {
        report.ok("cgroup_v2", "available (not enabled in phase 1)");
    } else {
        report.warn("cgroup_v2", "unified hierarchy not detected");
    }
}
