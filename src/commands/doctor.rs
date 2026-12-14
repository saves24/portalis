//! Read-only diagnosis of the database, store, live tree and sandbox.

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

    fn finish(self) -> Result<()> {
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
    say!("Portalis Doctor\n");

    match crate::portalisd::client::status(paths, std::time::Duration::from_millis(200)) {
        Ok(status) => {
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
    if let Ok(report) = crate::portalisd::client::verify(paths, std::time::Duration::from_millis(200)) {
        for problem in report.problems {
            say!("portalisd: {problem}\n");
        }
    }

    check_layout(paths, &mut report);
    check_config(paths, &mut report);
    check_runtime(&mut report);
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
        check_database(db, paths, &mut report);
        check_stores(paths, db, &mut report);
        check_links(paths, db, &mut report);
    } else {
        check_store_layout(paths, &mut report);
    }

    report.finish()
}

fn check_layout(paths: &Paths, report: &mut Report) {
    let directories = [
        ("data root", paths.data_root()),
        ("state", paths.state_dir()),
        ("database", paths.db_dir()),
        ("backup", paths.backup_root()),
        ("containers", paths.containers_dir()),
        ("runtime", paths.runtime_dir()),
        ("host dependencies", paths.host_deps_dir()),
        ("journals", paths.journals_dir()),
        ("build logs", paths.logs()),
        ("store", paths.store()),
        ("recipes", paths.recipes()),
        ("trusted keys", paths.trusted_keys()),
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

fn check_runtime(report: &mut Report) {
    match crate::runtime::backend::status() {
        Ok(Some(selection)) => {
            let detail = format!(
                "{} at {} ({})",
                selection.name.as_str(),
                selection.path.display(),
                selection.version_text()
            );
            if selection.name == crate::runtime::backend::RuntimeName::Pwrap {
                report.ok("runtime", detail);
            } else {
                let reason = selection
                    .fallback_reason
                    .as_deref()
                    .unwrap_or("pwrap is unavailable");
                report.warn("runtime", format!("{detail}; fallback: {reason}"));
            }
        }
        Ok(None) => report.fail("runtime", "pwrap and bubblewrap are both missing"),
        Err(error) => report.fail("runtime", format!("{error:#}")),
    }
}

fn check_config(paths: &Paths, report: &mut Report) {
    let file = paths.config_file();
    if !file.exists() {
        report.ok("configuration", "defaults in effect");
        return;
    }
    match crate::util::load_conf(&file) {
        Ok(_) => report.ok("configuration", file.display()),
        Err(error) => report.fail("configuration", format!("{error:#}")),
    }
}

fn check_systemd(paths: &Paths, report: &mut Report) {
    let unit = paths.shutdown_unit();
    if unit.exists() {
        report.ok("shutdown unit", unit.display());
    } else {
        report.warn("shutdown unit", format!("{} is missing", unit.display()));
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

fn check_database(db: &Db, paths: &Paths, report: &mut Report) {
    match db
        .conn
        .query_row("PRAGMA integrity_check", [], |row| row.get::<_, String>(0))
    {
        Ok(result) if result == "ok" => report.ok("database integrity", "ok"),
        Ok(result) => report.fail("database integrity", result),
        Err(error) => report.fail("database integrity", format!("{error}")),
    }
    match db.packages() {
        Ok(packages) => {
            report.ok("packages", packages.len());
        }
        Err(error) => report.fail("packages", format!("{error:#}")),
    }
    match db.pending_packages() {
        Ok(pending) if pending.is_empty() => report.ok("staged packages", "none"),
        Ok(pending) => report.warn("staged packages", pending.len()),
        Err(error) => report.fail("staged packages", format!("{error:#}")),
    }
    match db.generations() {
        Ok(generations) => report.ok("generations", generations.len()),
        Err(error) => report.fail("generations", format!("{error:#}")),
    }
    match db.duplicate_paths() {
        Ok(paths) if paths.is_empty() => report.ok("duplicate paths", "none"),
        Ok(paths) => report.fail("duplicate paths", paths.len()),
        Err(error) => report.fail("duplicate paths", format!("{error:#}")),
    }
    match db.owners_without_package() {
        Ok(paths) if paths.is_empty() => report.ok("orphan owners", "none"),
        Ok(paths) => report.warn("orphan owners", paths.len()),
        Err(error) => report.fail("orphan owners", format!("{error:#}")),
    }
    match db.staged_without_pending() {
        Ok(paths) if paths.is_empty() => report.ok("staged records", "none"),
        Ok(paths) => report.warn("staged records", paths.len()),
        Err(error) => report.fail("staged records", format!("{error:#}")),
    }
    check_recovery(paths, report);
}

fn check_recovery(paths: &Paths, report: &mut Report) {
    let mut journals = 0usize;
    let mut markers = 0usize;
    let mut count = |dir: &Path, journal_prefixes: &[&str], marker: bool| {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if marker {
                if name == "operation" || name == "activating" {
                    markers += 1;
                }
            } else if journal_prefixes
                .iter()
                .any(|prefix| name.starts_with(prefix))
                && (name.ends_with(".jsonl") || name.ends_with(".json"))
            {
                journals += 1;
            }
        }
    };
    count(&paths.state_dir(), &[], true);
    count(
        &paths.journals_dir(),
        &[
            crate::paths::ACTIVATION_JOURNAL_PREFIX,
            crate::paths::OPERATION_JOURNAL_PREFIX,
            crate::paths::ROLLBACK_JOURNAL_PREFIX,
        ],
        false,
    );
    if journals == 0 && markers == 0 {
        report.ok("recovery records", "none");
    } else {
        report.warn(
            "recovery records",
            format!("{journals} journal(s), {markers} marker(s); next write repairs"),
        );
    }
}

fn check_stores(paths: &Paths, db: &Db, report: &mut Report) {
    let store = paths.store();
    let entries = match fs::read_dir(&store) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            report.warn("store", format!("{} is missing", store.display()));
            return;
        }
        Err(error) => {
            report.fail("store", format!("{error}"));
            return;
        }
    };
    let mut dirs = 0usize;
    let mut unmarked = 0usize;
    for entry in entries.flatten() {
        if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            continue;
        }
        dirs += 1;
        if !entry.path().join(crate::archive::STORE_MARKER).is_file() {
            unmarked += 1;
        }
    }
    if unmarked == 0 {
        report.ok("store", format!("{dirs} store(s), all marked"));
    } else {
        report.warn(
            "store",
            format!("{dirs} store(s), {unmarked} without marker"),
        );
    }
    let mut missing = 0usize;
    if let Ok(packages) = db.packages() {
        for package in packages {
            if !Path::new(&package.store_path).is_dir() {
                missing += 1;
            }
        }
    }
    if missing > 0 {
        report.fail("store records", format!("{missing} missing store(s)"));
    }
    match crate::install::referenced_stores(paths, db) {
        Ok((used, unreadable)) => {
            if unreadable > 0 {
                report.warn(
                    "store references",
                    format!("{unreadable} unreadable reference source(s)"),
                );
            } else {
                let unreferenced = dirs.saturating_sub(used.len());
                if unreferenced > 0 {
                    report.warn(
                        "store references",
                        format!("{unreferenced} unreferenced store(s)"),
                    );
                } else {
                    report.ok("store references", "clean");
                }
            }
        }
        Err(error) => report.fail("store references", format!("{error:#}")),
    }
}

fn check_links(paths: &Paths, db: &Db, report: &mut Report) {
    let files = match db.all_files() {
        Ok(files) => files,
        Err(error) => {
            report.fail("live links", format!("{error:#}"));
            return;
        }
    };
    let store_only: std::collections::HashSet<String> = match db.packages() {
        Ok(packages) => packages
            .into_iter()
            .filter(|pkg| crate::stage::store::store_only(std::path::Path::new(&pkg.store_path)))
            .map(|pkg| pkg.name)
            .collect(),
        Err(error) => {
            report.fail("live links", format!("{error:#}"));
            return;
        }
    };
    let mut broken = 0usize;
    let mut wrong = 0usize;
    for (pkg, path, target) in files {
        if store_only.contains(&pkg) {
            continue;
        }
        let live = crate::links::live_path(&paths.target_root(), &path);
        match fs::read_link(&live) {
            Ok(actual) if actual.to_string_lossy() == target && fs::metadata(&live).is_ok() => {}
            Ok(actual) if actual.to_string_lossy() == target => broken += 1,
            Ok(_) => wrong += 1,
            Err(_) => broken += 1,
        }
    }
    if broken == 0 && wrong == 0 {
        report.ok("live links", "clean");
    } else {
        report.fail(
            "live links",
            format!("{broken} missing, {wrong} mismatched"),
        );
    }
}

fn check_store_layout(paths: &Paths, report: &mut Report) {
    if paths.store().is_dir() {
        report.ok("store", paths.store().display());
    } else {
        report.warn("store", format!("{} is missing", paths.store().display()));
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
