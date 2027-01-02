use super::Report;
use crate::db::Db;
use crate::paths::Paths;
use std::fs;

pub(super) fn check_integrity(paths: &Paths, report: &mut Report) {
    let mut all_problems: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    match crate::store::verify::inspect(paths) {
        Ok(problems) => all_problems.extend(problems),
        Err(error) => {
            all_problems.insert(format!("{error:#}"));
        }
    }
    match crate::install::pending::problems(paths) {
        Ok(pending_problems) => all_problems.extend(pending_problems),
        Err(error) => {
            all_problems.insert(format!("pending state scan failed: {error:#}"));
        }
    }
    for problem in all_problems {
        report.fail("integrity", problem);
    }
}

pub(super) fn check_layout(paths: &Paths, report: &mut Report) {
    let mut missing = Vec::new();
    for dir in paths.layout_directories() {
        match fs::symlink_metadata(&dir.path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let allowed = dir.allow_symlink
                    && fs::metadata(&dir.path)
                        .map(|meta| meta.is_dir())
                        .unwrap_or(false);
                if !allowed {
                    report.fail(
                        dir.label,
                        format!("{} is a symbolic link", dir.path.display()),
                    );
                }
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => report.fail(
                dir.label,
                format!("{} is not a directory", dir.path.display()),
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(dir.label.to_string());
            }
            Err(error) => report.fail(dir.label, format!("{error}")),
        }
    }
    if paths
        .data_root()
        .join(crate::layout_init::NEEDS_REINSTALL)
        .is_file()
    {
        report.fail("layout", "data root requires reinstall");
    }
    if missing.is_empty() {
        report.ok("layout", "directories present");
    } else {
        report.warn("layout", format!("missing: {}", missing.join(", ")));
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
