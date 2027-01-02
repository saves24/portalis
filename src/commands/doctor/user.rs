use super::checks::*;
use super::Report;
use crate::db::{self, Db};
use crate::paths::Paths;
use anyhow::Result;

pub(super) fn doctor_user(paths: &Paths, report: &mut Report) -> Result<()> {
    say!("Portalis Doctor (user scope)\n");
    check_integrity(paths, report);
    check_layout(paths, report);
    check_reclaimable(paths, report);
    if paths.is_initialized() {
        report.ok("initialization", "user layout marker present");
    } else {
        report.warn(
            "initialization",
            "user layout is not initialized; run a write command such as install",
        );
    }
    check_stores(paths, report);
    check_profiles(paths, report);
    check_sandbox(paths, report);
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
    report.finish()
}
