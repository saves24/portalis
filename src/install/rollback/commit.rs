use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};

use crate::db::Db;
use crate::paths::Paths;

use crate::install::generations::prune_after_write;
use crate::install::hooks::run_ld_cache_hooks;
use crate::install::operations::OperationJournal;
use crate::install::reindex;

pub(super) struct GenerationCommit<'a> {
    pub(super) id: i64,
    pub(super) state: &'a crate::db::State,
    pub(super) current_names: Vec<String>,
    pub(super) recovery: Option<PathBuf>,
    pub(super) removed: usize,
    pub(super) linked: usize,
}

/// Finishes a rollback whose database row is already written.
pub(super) fn commit_generation(
    db: &mut Db,
    paths: &Paths,
    target_root: &Path,
    commit: GenerationCommit<'_>,
    record: &mut Option<OperationJournal>,
) -> Result<()> {
    let GenerationCommit {
        id,
        state,
        current_names,
        recovery,
        removed,
        linked,
    } = commit;
    if let Some(journal) = record.take() {
        journal.commit()?;
    }
    if let Some(path) = &recovery {
        let _ = fs::remove_file(path);
        if let Some(dir) = path.parent() {
            let _ = crate::util::sync_dir(dir);
        }
    }
    let target_names: std::collections::HashSet<&str> =
        state.packages.iter().map(|row| row.name.as_str()).collect();
    for name in current_names {
        if !target_names.contains(name.as_str()) {
            if let Err(error) = crate::install::remove::remove_etc_link(paths, &name) {
                crate::util::warn(format_args!(
                    "the etc link for {name} was not removed: {error:#}"
                ));
            }
        }
    }
    for pkg in db.packages()? {
        if let Err(error) = crate::stage::expose_etc(Path::new(&pkg.store_path), &pkg.name, paths) {
            crate::util::warn(format_args!(
                "the etc link for {} was not refreshed: {error:#}",
                pkg.name
            ));
        }
    }
    // rebuild the derived edge tables after replace_state emptied them
    if let Err(error) = reindex(db, paths) {
        crate::util::warn(format_args!("derived tables not rebuilt: {error}"));
    }
    if let Err(error) = db.snapshot(&format!("rollback to generation {id}")) {
        crate::util::warn(format_args!(
            "rollback reached generation {id}, but its generation record failed: {error:#}"
        ));
    }
    prune_after_write(db, paths);
    for warning in run_ld_cache_hooks(target_root) {
        crate::util::warn(format_args!("{warning}"));
    }
    say!("rollback generation {id}: {linked} linked, {removed} unlinked");
    crate::json::done(serde_json::json!({
        "generation": id,
        "linked": linked,
        "unlinked": removed,
    }));
    Ok(())
}
