//! Maintenance commands: cleanup planning, housekeeping and store accounting.

use crate::db;
use crate::paths::Paths;
use anyhow::Result;

pub(crate) mod install;

mod clean;
mod doctor;
mod housekeeping;

pub(crate) use clean::clean_cmd;
pub(crate) use doctor::doctor;
pub(crate) use housekeeping::{
    backup_retention_days, build_dir_is_stale, housekeeping, stale_build_age, stale_build_dirs,
    stale_build_logs, stale_orphan_logs,
};

pub(crate) fn dir_size(path: &std::path::Path) -> u64 {
    let Ok(root) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if root.file_type().is_symlink() {
        return 0;
    }
    let mut total = 0;
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else { continue };
            let Ok(link_meta) = entry.path().symlink_metadata() else {
                continue;
            };
            if link_meta.file_type().is_symlink() {
                total += link_meta.len();
            } else if meta.is_dir() {
                total += dir_size(&entry.path());
            } else {
                total += meta.len();
            }
        }
    }
    total
}

/// Whether any running process holds a file from `store`, read from `/proc`.
///
/// Returns an error when the answer cannot be established: a caller that is
/// about to delete a store has to treat "unknown" as "in use".
pub(crate) fn store_in_use(store: &std::path::Path) -> Result<bool> {
    crate::proc::store_in_use_in(std::path::Path::new("/proc"), store)
}

pub(crate) fn report_reclaimable_stores(paths: &Paths, db: &db::Db) {
    let Ok((used, unreadable)) = crate::install::referenced_stores(paths, db) else {
        return;
    };
    if unreadable > 0 {
        say!(
            "note     {unreadable} generation manifest(s) could not be read; store reclamation stays off"
        );
        return;
    }
    let Ok(entries) = std::fs::read_dir(paths.store()) else {
        return;
    };
    let reclaimable = entries
        .flatten()
        .filter(|entry| entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false))
        .filter(|entry| !used.contains(&entry.file_name().to_string_lossy().to_string()))
        .count();
    if reclaimable > 0 {
        say!("note     {reclaimable} unreferenced store(s); `moirse clean --store` reclaims them");
    }
}

pub(crate) const STALE_BUILD_AGE: std::time::Duration = std::time::Duration::from_secs(3600);

#[cfg(test)]
mod tests {
    use super::{dir_size, stale_orphan_logs};

    #[test]
    fn a_size_scan_does_not_follow_a_symlink_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = dir.path().join("outside");
        std::fs::write(&outside, vec![0u8; 4096]).expect("outside file");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&outside, &link).expect("link");
        assert_eq!(
            dir_size(&link),
            0,
            "a symlink root was followed into its target"
        );
        assert_eq!(
            std::fs::metadata(&outside).expect("outside").len(),
            4096,
            "the target changed"
        );
    }

    #[test]
    fn an_orphan_build_log_is_stale() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = crate::paths::Paths::at(dir.path());
        paths.ensure_layout().expect("layout");
        let db = crate::db::Db::open(&paths, crate::db::Access::Write).expect("db");
        let log = paths.logs().join("gone-1.0-0001.log");
        std::fs::write(&log, b"portalis build gone 1.0\n").expect("log");
        let stale = stale_orphan_logs(&paths, &db).expect("orphans");
        assert_eq!(stale, vec![log]);
    }

    #[test]
    fn a_proc_that_cannot_be_read_is_an_error_not_a_free_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("no-such-proc");
        let store = dir.path().join("store");
        let answer = crate::proc::store_in_use_in(&missing, &store);
        assert!(
            answer.is_err(),
            "an unreadable /proc was reported as {answer:?}"
        );
    }

    #[test]
    fn a_store_no_process_maps_is_not_in_use() {
        let dir = tempfile::tempdir().expect("tempdir");
        let proc_root = dir.path().join("proc");
        std::fs::create_dir_all(proc_root.join("1")).expect("proc dir");
        std::fs::create_dir_all(proc_root.join("1/fd")).expect("fd dir");
        std::fs::write(
            proc_root.join("1/maps"),
            "7f00-7f01 r-xp 00000000 00:00 0 /usr/lib/libc.so.6\n",
        )
        .expect("maps");
        let store = dir.path().join("store");
        assert!(
            !crate::proc::store_in_use_in(&proc_root, &store).expect("answer"),
            "a store nothing maps was reported as in use"
        );
        std::fs::write(
            proc_root.join("1/maps"),
            format!("7f00-7f01 r-xp 00000000 00:00 0 {}\n", store.display()),
        )
        .expect("maps");
        assert!(
            crate::proc::store_in_use_in(&proc_root, &store).expect("answer"),
            "a mapped store was reported as free"
        );
    }
}

#[cfg(test)]
mod store_reference_tests {
    use crate::install::linked_store_names;
    use crate::paths::Paths;
    use std::path::Path;

    #[test]
    fn a_runpath_entry_names_the_store_it_lives_in() {
        let root = Path::new("/usr/portalis/packages");
        assert_eq!(
            crate::install::store_name_under(
                root,
                "/usr/portalis/packages/zlib-1.3-abc123/usr/lib",
            )
            .as_deref(),
            Some("zlib-1.3-abc123")
        );
    }

    #[test]
    fn an_entry_outside_the_store_names_nothing() {
        let root = Path::new("/usr/portalis/packages");
        assert_eq!(crate::install::store_name_under(root, "/usr/lib"), None);
    }

    #[test]
    fn relative_and_absolute_live_links_name_their_stores() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(dir.path());
        let first = paths.store().join("first-1.0-aaaa");
        let second = paths.store().join("second-1.0-bbbb");
        std::fs::create_dir_all(first.join("usr/lib")).expect("first store");
        std::fs::create_dir_all(second.join("usr/lib")).expect("second store");
        let live = paths.target_root().join("usr/bin");
        std::fs::create_dir_all(&live).expect("live");
        std::os::unix::fs::symlink(
            "../../usr/portalis/packages/first-1.0-aaaa/usr/lib/x",
            live.join("relative"),
        )
        .expect("relative link");
        std::os::unix::fs::symlink(second.join("usr/lib/y"), live.join("absolute"))
            .expect("absolute link");

        let names = linked_store_names(&paths).expect("store links");
        assert!(names.contains("first-1.0-aaaa"), "{names:?}");
        assert!(names.contains("second-1.0-bbbb"), "{names:?}");
    }
}
