use super::checks::*;
use super::Report;
use crate::db::{self, Db};
use crate::paths::Paths;
use anyhow::Result;
use std::path::Path;

pub(super) fn doctor_user(paths: &Paths, report: &mut Report) -> Result<()> {
    say!("Portalis Doctor (user scope)\n");
    check_portalisd(paths, report);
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
    check_runtime(paths, report);
    check_stores(paths, report);
    check_profiles(paths, report);
    check_sandbox(paths, report);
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

pub(super) fn check_user_capabilities(report: &mut Report) {
    let seccomp = std::fs::read_to_string("/proc/sys/kernel/seccomp/actions_avail")
        .map(|text| !text.trim().is_empty())
        .unwrap_or(false)
        || std::fs::read_to_string("/proc/self/status")
            .map(|text| text.lines().any(|line| line.starts_with("Seccomp:")))
            .unwrap_or(false);
    if seccomp {
        report.ok(
            "seccomp",
            "enabled for pstratum-managed processes (kernel support detected)",
        );
    } else {
        report.warn("seccomp", "unavailable");
    }

    let landlock = unsafe {
        libc::syscall(
            444 as libc::c_long,
            std::ptr::null::<libc::c_void>(),
            0usize,
            1usize,
        )
    };
    if landlock >= 1 {
        report.ok(
            "landlock",
            format!("ABI {landlock} available (build sandbox fallback)"),
        );
    } else {
        report.warn("landlock", "unavailable or disabled");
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
    let apparmor_restricted =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .ok()
            .map(|value| value.trim() == "1")
            .unwrap_or(false);
    if userns && apparmor_restricted {
        report.warn(
            "user_namespaces",
            "kernel supports user namespaces but AppArmor restricts unprivileged ones; a root-owned pstratum with a userns authorization profile is required",
        );
    } else if userns {
        report.ok("user_namespaces", "available");
    } else {
        report.warn("user_namespaces", "unavailable or restricted");
    }

    if Path::new("/sys/fs/cgroup/cgroup.controllers").is_file() {
        report.ok("cgroup_v2", "available");
    } else {
        report.warn("cgroup_v2", "unified hierarchy not detected");
    }
}
