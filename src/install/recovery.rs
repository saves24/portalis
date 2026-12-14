//! Recovery of interrupted activation and live-tree operations.
//!
//! A write command calls `recover_before_write` once, before it opens a
//! transaction. The activation record is replayed first; the operation record
//! and live-link repair follow.

use anyhow::{Context, Result};
use std::fs;
use std::path::PathBuf;

use crate::db::Db;
use crate::paths::Paths;

use super::journal::{OPERATION_PREFIX, PREFIX, ROLLBACK_PREFIX};

/// Recovers both activation and operation state, optionally discarding records.
pub(crate) fn recover_before_write(paths: &Paths, db: &Db, discard: bool) -> Result<usize> {
    if discard {
        discard_recovery(paths)?;
    }
    clear_stale_build_dirs(paths);
    let restored = super::journal::replay(paths, &paths.target_root(), Some(db))
        .map_err(|error| blocked("activation", error))?;
    clear_activation_marker(paths)?;
    super::operations::recover_operations(db, paths)
        .map_err(|error| blocked("operation", error))?;
    recover_integrity_records(db, paths).map_err(|error| blocked("integrity record", error))?;
    db.clear_protected_scopes()
        .map_err(|error| blocked("protected scope cleanup", error))?;
    if restored > 0 {
        say!("recovered {restored} path(s) from an activation that did not finish");
    }
    Ok(restored)
}

/// Restores only the database copies of a manifest or file ledger when a
/// retained generation still carries the same package and the same digest.
/// Current store contents are deliberately not used as a replacement baseline:
/// a changed file must not become its own new trust record.
fn recover_integrity_records(db: &Db, paths: &Paths) -> Result<usize> {
    let packages = db.packages()?;
    if packages.is_empty() {
        return Ok(0);
    }
    let generations: Vec<i64> = db.generations()?.into_iter().map(|(id, _, _)| id).collect();
    let mut restored = 0usize;
    db.begin()?;
    let result = (|| -> Result<usize> {
        for pkg in &packages {
            let manifest = db.manifest_of(&pkg.name)?;
            let files = db.files_of(&pkg.name)?;
            if manifest.is_some() && !files.is_empty() {
                continue;
            }
            let manifest_missing = manifest.is_none();
            let selected = match manifest.as_deref() {
                Some(canonical) => {
                    let Some(manifest) = parse_recoverable_manifest(pkg, canonical) else {
                        crate::util::warn(format_args!(
                            "the recorded manifest for {} is not usable; its file ledger was not reconstructed",
                            pkg.name
                        ));
                        continue;
                    };
                    Some((manifest, canonical.to_string()))
                }
                None => generation_manifest(db, pkg, &generations)?,
            };
            let Some((manifest, canonical)) = selected else {
                crate::util::warn(format_args!(
                    "no trusted generation carries an integrity record for {} {}; \
                     its integrity state is unknown, but the installed files remain usable",
                    pkg.name, pkg.version
                ));
                continue;
            };
            let digest = crate::util::sha256_bytes(canonical.as_bytes());
            if !pkg.manifest_digest.is_empty() && digest != pkg.manifest_digest {
                crate::util::warn(format_args!(
                    "the recovered manifest for {} hashes to {digest}, not {}; it was not used",
                    pkg.name, pkg.manifest_digest
                ));
                continue;
            }
            if manifest_missing && db.insert_recovered_manifest(&pkg.name, &canonical)? > 0 {
                crate::util::warn(format_args!(
                    "recovered the integrity manifest for {} {} from a retained generation",
                    pkg.name, pkg.version
                ));
                restored += 1;
            }
            if pkg.manifest_digest.is_empty()
                && db.set_recovered_manifest_digest(&pkg.name, &digest)? > 0
            {
                restored += 1;
            }
            if files.is_empty() {
                let recipe = crate::recipe::Recipe::load(&paths.recipe_file(&pkg.name)).ok();
                let all_preserved = recipe.as_ref().is_some_and(|recipe| {
                    !manifest.files.is_empty()
                        && manifest.files.iter().all(|file| {
                            crate::verify::is_preserved(&recipe.files.preserve, &file.path)
                        })
                });
                if all_preserved {
                    continue;
                }
                for file in &manifest.files {
                    if let Some((owner, _)) = db.owner(&file.path)? {
                        if owner != pkg.name {
                            crate::util::warn(format_args!(
                                "{} is already recorded by {owner}; its record was not rebuilt from {}'s manifest",
                                file.path, pkg.name
                            ));
                            continue;
                        }
                    }
                    let target = match file.link.as_deref() {
                        Some(link) => link.to_string(),
                        None => {
                            pkg.store_path.trim_end_matches('/').to_string()
                                + "/"
                                + file.path.trim_start_matches('/')
                        }
                    };
                    db.insert_file(&pkg.name, file, &target)?;
                    restored += 1;
                }
                if !manifest.files.is_empty() {
                    crate::util::warn(format_args!(
                        "recovered the file ledger for {} {} from a retained manifest",
                        pkg.name, pkg.version
                    ));
                }
            }
        }
        Ok(restored)
    })();
    match result {
        Ok(restored) => {
            db.commit()?;
            Ok(restored)
        }
        Err(error) => {
            db.abort();
            Err(error)
        }
    }
}

fn parse_recoverable_manifest(
    pkg: &crate::db::PackageRow,
    canonical: &str,
) -> Option<crate::recipe::BuildManifest> {
    let manifest = serde_json::from_str::<crate::recipe::BuildManifest>(canonical).ok()?;
    if manifest.name != pkg.name
        || manifest.version != pkg.version
        || manifest.recipe_sha256 != pkg.recipe_sha256
    {
        return None;
    }
    Some(manifest)
}

fn generation_manifest(
    db: &Db,
    pkg: &crate::db::PackageRow,
    generations: &[i64],
) -> Result<Option<(crate::recipe::BuildManifest, String)>> {
    for id in generations.iter().rev() {
        let state = match db.state_of(*id) {
            Ok(Some(state)) => state,
            Ok(None) => continue,
            Err(error) => {
                crate::util::warn(format_args!(
                    "retained generation {id} could not be read for integrity recovery: {error:#}"
                ));
                continue;
            }
        };
        let Some(previous) = state.packages.iter().find(|row| row.name == pkg.name) else {
            continue;
        };
        if previous.version != pkg.version
            || previous.store_path != pkg.store_path
            || previous.recipe_sha256 != pkg.recipe_sha256
        {
            continue;
        }
        let Some((_, canonical)) = state.manifests.iter().find(|(name, _)| name == &pkg.name)
        else {
            continue;
        };
        let Some(manifest) = parse_recoverable_manifest(pkg, canonical) else {
            continue;
        };
        let digest = crate::util::sha256_bytes(canonical.as_bytes());
        if !pkg.manifest_digest.is_empty() && digest != pkg.manifest_digest {
            continue;
        }
        return Ok(Some((manifest, canonical.clone())));
    }
    Ok(None)
}

fn blocked(stage: &str, error: anyhow::Error) -> anyhow::Error {
    crate::error::Coded::new(
        crate::error::Code::RecoveryBlocked,
        format!(
            "an interrupted {stage} could not be repaired; no write command runs until it is.\n{error:#}"
        ),
    )
    .into()
}

/// Removes the marker once the activation record has been replayed.
fn clear_activation_marker(paths: &Paths) -> Result<()> {
    let marker = paths.activation_marker();
    match fs::remove_file(&marker) {
        Ok(()) => {
            if let Some(parent) = marker.parent() {
                let _ = crate::util::sync_dir(parent);
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", marker.display())),
    }
}

/// Removes build workspaces left by a command that was killed.
fn clear_stale_build_dirs(paths: &Paths) {
    let Ok(entries) = fs::read_dir(paths.state_dir()) else {
        return;
    };
    let mut stale: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with("build-") && entry.path().is_dir() {
            stale.push(entry.path());
        }
    }
    kill_builders_in(&stale);
    for dir in stale {
        let _ = fs::remove_dir_all(dir);
    }
}

/// Kills processes whose working directory or executable sits in a workspace
/// that the next command is about to remove.
fn kill_builders_in(workspaces: &[PathBuf]) {
    if workspaces.is_empty() {
        return;
    }
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|text| text.parse::<i32>().ok()) else {
            continue;
        };
        if pid == std::process::id() as i32 {
            continue;
        }
        let cwd = fs::read_link(format!("/proc/{pid}/cwd")).ok();
        let exe = fs::read_link(format!("/proc/{pid}/exe")).ok();
        let inside = cwd.iter().chain(exe.iter()).any(|path| {
            workspaces
                .iter()
                .any(|workspace| path.starts_with(workspace))
        });
        if inside {
            // Safety: the pid names a process working inside a workspace owned
            // by this manager, and the call only sends a signal.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

/// Drops the activation and operation records a write command refuses to run past.
pub(crate) fn discard_recovery(paths: &Paths) -> Result<usize> {
    let mut dropped = 0usize;
    let journals = paths.journals_dir();
    if let Ok(entries) = fs::read_dir(&journals) {
        for entry in entries {
            let entry = entry.with_context(|| format!("reading {}", journals.display()))?;
            let name = entry.file_name().to_string_lossy().to_string();
            let journal = (name.starts_with(PREFIX) || name.starts_with(OPERATION_PREFIX))
                && name.ends_with(".jsonl")
                || (name.starts_with(ROLLBACK_PREFIX) && name.ends_with(".json"));
            if !journal {
                continue;
            }
            if fs::remove_file(entry.path()).is_ok() {
                say!("dropped  {}", entry.path().display());
                dropped += 1;
            }
        }
    }
    let state = paths.state_dir();
    for name in [
        crate::paths::OPERATION_MARKER,
        crate::paths::ACTIVATING_MARKER,
    ] {
        let marker = state.join(name);
        if fs::remove_file(&marker).is_ok() {
            say!("dropped  {}", marker.display());
            dropped += 1;
        }
    }
    if dropped == 0 {
        say!("nothing  to discard");
    } else {
        say!("note     the paths the dropped records named are no longer rolled back;");
        say!("         reinstall the affected packages if the tree looks wrong");
    }
    Ok(dropped)
}
