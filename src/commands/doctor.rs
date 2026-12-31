//! Read-only diagnosis of the database, layout, stores and sandbox.

mod checks;
mod user;

use crate::db::{self, Db};
use crate::paths::Paths;
use anyhow::{bail, Result};

use checks::*;
use user::*;

#[derive(Default)]
struct Report {
    warnings: usize,
    errors: usize,
}

impl Report {
    fn ok(&self, label: &str, detail: impl std::fmt::Display) {
        say!("[ OK ] {label:<24} {detail}");
    }

    fn info(&self, label: &str, detail: impl std::fmt::Display) {
        say!("[INFO] {label:<24} {detail}");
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
    say!("Portalis Doctor (system scope)\n");

    check_portalisd(paths, &mut report);

    check_layout(paths, &mut report);
    check_runtime(paths, &mut report);
    check_stores(paths, &mut report);
    check_reclaimable(paths, &mut report);
    check_run_records(paths, &mut report);
    check_profiles(paths, &mut report);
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

