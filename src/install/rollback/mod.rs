//! Rolling the tree back to a recorded generation.
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

use crate::db::Db;
use crate::links::{live_path, remove_in_live, repair_links, safe_symlink};
use crate::paths::Paths;

use commit::{commit_generation, GenerationCommit};
use restore::{adopted_entries, restore_files, RestoreFiles};

mod adopted;
mod commit;
mod restore;

pub(super) use adopted::recover_adopted;

fn refuse_busy_rollback(
    id: i64,
    current: &[crate::db::FileRow],
    desired: &std::collections::BTreeMap<String, String>,
    paths: &Paths,
) -> Result<()> {
    // a path this generation drops must not be in use or on the boot chain: the
    // same rule install and remove follow
    let in_use =
        crate::proc::live_paths_in_use(paths).context("cannot tell which files are in use")?;
    let busy: Vec<String> = current
        .iter()
        .map(|file| &file.path)
        .filter(|path| !desired.contains_key(*path))
        .filter(|path| crate::proc::is_critical_path(path, &in_use))
        .cloned()
        .chain(
            desired
                .iter()
                .filter(|(path, target)| {
                    let live = live_path(&paths.target_root(), path);
                    fs::read_link(&live)
                        .map(|current| current.to_string_lossy() != target.as_str())
                        .unwrap_or(true)
                })
                .map(|(path, _)| path)
                .filter(|path| crate::proc::is_critical_path(path, &in_use))
                .cloned(),
        )
        .collect();
    if !busy.is_empty() {
        let shown: Vec<String> = busy.iter().take(5).map(|path| path.to_string()).collect();
        bail!(
            "refusing to roll back to generation {id}: {} file(s) are in use or on the boot chain ({}{})\n\
             stop the programs first",
            busy.len(),
            shown.join(", "),
            if busy.len() > shown.len() { ", …" } else { "" }
        );
    }
    Ok(())
}

fn validate_rollback(
    db: &Db,
    paths: &Paths,
    id: i64,
) -> Result<(
    crate::db::State,
    std::collections::BTreeMap<String, String>,
    Vec<crate::db::FileRow>,
)> {
    let state = match db.state_of(id)? {
        Some(s) => s,
        None => bail!("generation not found: {id}"),
    };
    let store_only: std::collections::BTreeSet<&str> = state
        .packages
        .iter()
        .filter(|pkg| crate::stage::store::store_only(Path::new(&pkg.store_path)))
        .map(|pkg| pkg.name.as_str())
        .collect();
    for file in &state.files {
        if file.sha256.is_empty() || !Path::new(&file.link_target).is_absolute() {
            continue;
        }
        if !Path::new(&file.link_target).exists() {
            bail!(
                "generation {id} references a store file that no longer exists: {}",
                file.link_target
            );
        }
    }
    let desired: std::collections::BTreeMap<String, String> = state
        .files
        .iter()
        .filter(|file| !store_only.contains(file.pkg.as_str()))
        .map(|f| (f.path.clone(), f.link_target.clone()))
        .collect();
    let mut current = Vec::new();
    for row in db.current_files()? {
        let current_store_only = db
            .package(&row.pkg)?
            .map(|pkg| crate::stage::store::store_only(Path::new(&pkg.store_path)))
            .unwrap_or(false);
        if !current_store_only {
            current.push(row);
        }
    }
    refuse_busy_rollback(id, &current, &desired, paths)?;
    Ok((state, desired, current))
}

fn verify_rollback_signature(paths: &Paths, state: &crate::db::State) -> Result<()> {
    if !crate::resolve::require_signature(paths)?
        && !crate::sign::has_trusted_keys(&paths.trusted_keys())?
    {
        return Ok(());
    }
    for package in &state.packages {
        let Some(signature) = package.signature.as_deref().filter(|sig| !sig.is_empty()) else {
            bail!(
                "refusing to roll back: generation contains unsigned package {}",
                package.name
            );
        };
        let Some((_, manifest)) = state
            .manifests
            .iter()
            .find(|(name, _)| name == &package.name)
        else {
            bail!(
                "refusing to roll back: generation has no manifest for {}",
                package.name
            );
        };
        let parsed: crate::recipe::BuildManifest = serde_json::from_str(manifest)
            .with_context(|| format!("parsing the manifest for {}", package.name))?;
        if parsed.name != package.name
            || parsed.version != package.version
            || parsed.recipe_sha256 != package.recipe_sha256
            || crate::util::sha256_bytes(manifest.as_bytes()) != package.manifest_digest
        {
            bail!(
                "refusing to roll back: manifest for {} does not match the package row",
                package.name
            );
        }
        if !crate::sign::verify_bytes(manifest.as_bytes(), signature, &paths.trusted_keys())? {
            bail!(
                "refusing to roll back: signature for {} does not verify",
                package.name
            );
        }
    }
    Ok(())
}

pub fn rollback(id: i64, db: &mut Db, paths: &Paths) -> Result<()> {
    let (state, desired, current) = validate_rollback(db, paths, id)?;
    verify_rollback_signature(paths, &state)?;
    let target_root = paths.target_root();

    let stores: Vec<String> = state
        .packages
        .iter()
        .map(|package| package.store_path.clone())
        .collect();
    let mut record = Some(super::operations::OperationJournal::begin(
        paths,
        &format!("rollback to generation {id}"),
        &stores,
    )?);
    if state
        .files
        .iter()
        .any(|file| crate::policy::is_protected_path(&file.path))
    {
        if let Some(journal) = record.as_mut() {
            journal.allow_protected()?;
        }
    }
    let target_digest = crate::util::sha256_bytes(&serde_json::to_vec(&state)?);
    if let Some(journal) = record.as_mut() {
        journal.target(&target_digest)?;
    }
    let (removed, linked) = match reapply_links(&target_root, &desired, &current, &mut record) {
        Ok(counts) => counts,
        Err(error) => {
            // the tree was already partly rewritten; bring the links back in step
            // with the database before reporting the failure
            if let Err(repair) = repair_links(db, paths) {
                if let Some(journal) = record.take() {
                    journal.keep();
                }
                return Err(error.context(format!(
                    "rollback failed and the links could not be reconciled: {repair:#}"
                )));
            }
            if let Some(journal) = record.take() {
                if let Err(commit) = journal.commit() {
                    return Err(error.context(format!(
                        "rollback was reconciled, but its operation record was not closed: {commit:#}"
                    )));
                }
            }
            return Err(error);
        }
    };

    let current_adopted = adopted_entries(db)?;
    let current_names: Vec<String> = db.packages()?.into_iter().map(|row| row.name).collect();
    let recovery = match restore_files(
        db,
        paths,
        &target_root,
        RestoreFiles {
            id,
            state: &state,
            current_adopted: &current_adopted,
        },
        &mut record,
    ) {
        Ok(recovery) => recovery,
        Err((error, _keep_marker)) => {
            // The live tree was already rewritten; bring the links back in
            // step with whichever database state won before reporting.
            if let Err(repair) = repair_links(db, paths) {
                if let Some(journal) = record.take() {
                    journal.keep();
                }
                return Err(error.context(format!(
                    "rollback failed and the links could not be reconciled: {repair:#}"
                )));
            }
            if let Some(journal) = record.take() {
                journal.keep();
            }
            if let Err(error) = crate::install::reindex(db, paths) {
                crate::util::warn(format_args!("derived tables not rebuilt: {error}"));
            }
            return Err(error.context(
                "rollback did not finish; links were rebuilt from the database and the operation record was kept for recovery",
            ));
        }
    };
    commit_generation(
        db,
        paths,
        &target_root,
        GenerationCommit {
            id,
            state: &state,
            current_names,
            recovery,
            removed,
            linked,
        },
        &mut record,
    )
}

/// Restores the newest generation that contains a package at the requested version.
pub fn rollback_version(name: &str, version: &str, db: &mut Db, paths: &Paths) -> Result<()> {
    if !crate::recipe::valid_package_name(name) {
        bail!("invalid package name: {name}");
    }
    if version.is_empty() {
        bail!("invalid package version: {version}");
    }
    let mut selected = None;
    for (id, _, note) in db.generations()?.into_iter().rev() {
        let state = match db.state_of(id) {
            Ok(Some(state)) => state,
            Ok(None) => continue,
            Err(error) => {
                crate::util::warn(format_args!("generation {id} cannot be read: {error:#}"));
                continue;
            }
        };
        if state
            .packages
            .iter()
            .any(|package| package.name == name && package.version == version)
        {
            selected = Some((id, note));
            break;
        }
    }
    let Some((id, note)) = selected else {
        bail!("no generation contains {name} at version {version}");
    };
    say!(
        "rollback {name} {version}: restoring generation {id} ({note}); the whole package set will be restored"
    );
    rollback(id, db, paths)
}

fn reapply_links(
    target_root: &Path,
    desired: &std::collections::BTreeMap<String, String>,
    current: &[crate::db::FileRow],
    record: &mut Option<super::operations::OperationJournal>,
) -> Result<(usize, usize)> {
    let current_targets: std::collections::BTreeMap<&str, &str> = current
        .iter()
        .map(|file| (file.path.as_str(), file.link_target.as_str()))
        .collect();
    let current_files: std::collections::BTreeMap<&str, &crate::db::FileRow> = current
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect();
    let mut unlinked: Vec<(String, String)> = Vec::new();
    for file in current {
        if desired.contains_key(&file.path) {
            continue;
        }
        let live = live_path(target_root, &file.path);
        if let Ok(meta) = fs::symlink_metadata(&live) {
            if meta.file_type().is_symlink() {
                let current_target = fs::read_link(&live)
                    .map(|target| target.to_string_lossy().to_string())
                    .unwrap_or_default();
                if current_target.as_str() != file.link_target.as_str() {
                    say!("skip     {} (user owned symlink)", file.path);
                    continue;
                }
                if crate::policy::is_systemd_unit_file(&file.path) {
                    let state = crate::install::protection::unit_state(
                        target_root,
                        &file.path,
                        &file.sha256,
                        &file.link_target,
                    );
                    if !matches!(state, crate::install::protection::UnitState::Pristine) {
                        say!(
                            "skip     {} (systemd unit may have been modified or is uncertain)",
                            file.path
                        );
                        continue;
                    }
                }
                if let Some(journal) = record.as_mut() {
                    journal.record(&super::journal::Entry {
                        path: file.path.clone(),
                        previous: super::journal::Previous::Symlink {
                            target: current_target,
                        },
                    })?;
                }
                crate::links::remove_in_live(target_root, &file.path)?;
                unlinked.push((file.path.clone(), file.link_target.clone()));
            }
        }
    }

    let mut linked: Vec<String> = Vec::new();
    for (path, link_target) in desired {
        let live = live_path(target_root, path);
        // A rollback must not replace a unit the user may have edited through
        // the link. Compare against the current package's recorded digest, not
        // only against the generation's link target.
        if crate::policy::is_systemd_unit_file(path) {
            let state = match current_files.get(path.as_str()) {
                Some(row) => crate::install::protection::unit_state(
                    target_root,
                    path,
                    &row.sha256,
                    &row.link_target,
                ),
                None => match fs::symlink_metadata(&live) {
                    Ok(_) => crate::install::protection::UnitState::Unknown,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        crate::install::protection::UnitState::Missing
                    }
                    Err(_) => crate::install::protection::UnitState::Unknown,
                },
            };
            if !matches!(
                state,
                crate::install::protection::UnitState::Missing
                    | crate::install::protection::UnitState::Pristine
            ) {
                say!("skip     {path} (systemd unit may have been modified or is uncertain)");
                continue;
            }
        }
        if let Ok(meta) = fs::symlink_metadata(&live) {
            if !meta.file_type().is_symlink() {
                say!("skip     {path} (user owned file)");
                continue;
            }
            let current_target = fs::read_link(&live)
                .map(|target| target.to_string_lossy().to_string())
                .unwrap_or_default();
            if let Some(expected) = current_targets.get(path.as_str()) {
                if current_target.as_str() != *expected {
                    say!("skip     {path} (user owned symlink)");
                    continue;
                }
            }
        }
        if let Some(journal) = record.as_mut() {
            let previous = match fs::symlink_metadata(&live) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let target = fs::read_link(&live)?;
                    super::journal::Previous::Symlink {
                        target: target.to_string_lossy().to_string(),
                    }
                }
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    super::journal::Previous::Missing
                }
                Err(error) => {
                    return Err(error).with_context(|| format!("reading {}", live.display()));
                }
            };
            journal.record(&super::journal::Entry {
                path: path.clone(),
                previous,
            })?;
        }
        let store = link_target
            .strip_suffix(path.as_str())
            .map(std::path::PathBuf::from);
        crate::policy::validate_link_target(
            target_root,
            path,
            link_target,
            store.as_deref(),
            None,
        )?;
        if let Err(error) = safe_symlink(target_root, path, link_target) {
            // Links created by this attempt are dropped, then the ones it removed
            // are recreated.
            for made in linked.iter().rev() {
                if let Err(cleanup) = remove_in_live(target_root, made) {
                    crate::util::warn(format_args!("{made} was not cleared: {cleanup:#}"));
                }
            }
            for (old_path, old_target) in unlinked.iter().rev() {
                if let Err(cleanup) = crate::policy::validate_link_target(
                    target_root,
                    old_path,
                    old_target,
                    None,
                    None,
                )
                .and_then(|()| safe_symlink(target_root, old_path, old_target))
                {
                    crate::util::warn(format_args!("{old_path} was not pointed back: {cleanup:#}"));
                }
            }
            return Err(error);
        }
        linked.push(path.clone());
    }

    Ok((unlinked.len(), linked.len()))
}
