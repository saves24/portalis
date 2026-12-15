use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::fs::{
    is_empty_dir, optional_metadata, reject_symlinked_files, remove_empty_or_absent,
    remove_file_if_present, require_directory, sync_dir,
};
use super::legacy::Legacy;
use crate::paths::{self, Paths};

struct Move {
    source: PathBuf,
    target: PathBuf,
    is_dir: bool,
}

pub(super) struct Plan {
    moves: Vec<Move>,
    old_state: PathBuf,
    old_db: PathBuf,
    old_builds: PathBuf,
    old_log_root: PathBuf,
    legacy_lock: Option<PathBuf>,
}

impl Plan {
    pub(super) fn build(paths: &Paths, legacy: &Legacy) -> Result<Self> {
        let mut moves = Vec::new();
        let mut legacy_lock = None;

        if let Some(meta) = optional_metadata(&legacy.db)? {
            require_directory(&legacy.db, &meta, "legacy database directory")?;
            reject_symlinked_files(&legacy.db, "legacy database directory")?;
            add_move(&mut moves, &legacy.db, &paths.db_dir(), true)?;
        }
        if let Some(meta) = optional_metadata(&legacy.builds)? {
            require_directory(&legacy.builds, &meta, "legacy build log directory")?;
            reject_symlinked_files(&legacy.builds, "legacy build log directory")?;
            add_move(&mut moves, &legacy.builds, &paths.logs(), true)?;
        }

        if let Some(meta) = optional_metadata(&legacy.state)? {
            require_directory(&legacy.state, &meta, "legacy state directory")?;
            for entry in fs::read_dir(&legacy.state)
                .with_context(|| format!("reading {}", legacy.state.display()))?
            {
                let entry = entry?;
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("legacy state contains a non-UTF-8 name"))?;
                let source = entry.path();
                let target = match name.as_str() {
                    "lock" => {
                        legacy_lock = Some(source);
                        continue;
                    }
                    "last-good.json" | paths::OPERATION_MARKER | paths::ACTIVATING_MARKER => {
                        paths.state_dir().join(&name)
                    }
                    "backup" => paths.backup_root(),
                    "containers" => paths.containers_dir(),
                    "host-deps" => paths.host_deps_dir(),
                    _ if name.starts_with(paths::ACTIVATION_JOURNAL_PREFIX) => {
                        paths.journals_dir().join(&name)
                    }
                    _ if name.starts_with(paths::OPERATION_JOURNAL_PREFIX) => {
                        paths.journals_dir().join(&name)
                    }
                    _ if name.starts_with(paths::ROLLBACK_JOURNAL_PREFIX) => {
                        paths.journals_dir().join(&name)
                    }
                    _ if name.starts_with("build-") => paths.state_dir().join(&name),
                    _ => bail!(
                        "refusing to migrate unknown legacy state entry: {}",
                        source.display()
                    ),
                };
                let meta = entry.metadata()?;
                let is_dir = meta.is_dir();
                if !is_dir && !meta.is_file() {
                    bail!(
                        "refusing to migrate non-file legacy entry: {}",
                        source.display()
                    );
                }
                add_move(&mut moves, &source, &target, is_dir)?;
            }
        }

        Ok(Self {
            moves,
            old_state: legacy.state.clone(),
            old_db: legacy.db.clone(),
            old_builds: legacy.builds.clone(),
            old_log_root: legacy.log_root.clone(),
            legacy_lock,
        })
    }

    /// A migration moves directories with `rename`; refuse early when the old
    /// and new locations are on different filesystems instead of failing part
    /// way through the plan.
    fn check_filesystems(&self) -> Result<()> {
        for item in &self.moves {
            if !item.source.exists() {
                continue;
            }
            let source_dev = fs::metadata(&item.source)
                .with_context(|| format!("inspecting {}", item.source.display()))?
                .dev();
            let mut target = item.target.as_path();
            let target_dev = loop {
                match fs::metadata(target) {
                    Ok(metadata) => break metadata.dev(),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        target = target.parent().ok_or_else(|| {
                            anyhow::anyhow!(
                                "cannot find a filesystem for {}",
                                item.target.display()
                            )
                        })?;
                    }
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("inspecting {}", target.display()));
                    }
                }
            };
            if source_dev != target_dev {
                bail!(
                    "refusing to migrate {} to {}: old and new data are on different filesystems; move the data to one filesystem before retrying",
                    item.source.display(),
                    item.target.display()
                );
            }
        }
        Ok(())
    }

    pub(super) fn execute(&self) -> Result<()> {
        self.check_filesystems()?;
        for item in &self.moves {
            if !item.source.exists() {
                continue;
            }
            if item.target.exists() {
                let meta = fs::symlink_metadata(&item.target)
                    .with_context(|| format!("inspecting {}", item.target.display()))?;
                if !item.is_dir || !meta.is_dir() {
                    bail!(
                        "refusing to overwrite {} while migrating {}",
                        item.target.display(),
                        item.source.display()
                    );
                }
                for child in fs::read_dir(&item.source)
                    .with_context(|| format!("reading {}", item.source.display()))?
                {
                    let child = child?;
                    let destination = item.target.join(child.file_name());
                    if destination.exists() {
                        bail!(
                            "refusing to overwrite {} while migrating {}",
                            destination.display(),
                            child.path().display()
                        );
                    }
                    fs::rename(child.path(), &destination).with_context(|| {
                        format!("moving {} to {}", child.path().display(), destination.display())
                    })?;
                }
                fs::remove_dir(&item.source)
                    .with_context(|| format!("removing {}", item.source.display()))?;
                if let Some(parent) = item.target.parent() {
                    sync_dir(parent)?;
                }
                continue;
            }
            if let Some(parent) = item.target.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
            }
            fs::rename(&item.source, &item.target).with_context(|| {
                format!(
                    "moving {} to {} (old and new data must be on the same filesystem)",
                    item.source.display(),
                    item.target.display()
                )
            })?;
            if let Some(parent) = item.target.parent() {
                sync_dir(parent)?;
            }
        }
        Ok(())
    }

    pub(super) fn finish(&self) -> Result<()> {
        if let Some(lock) = &self.legacy_lock {
            remove_file_if_present(lock)?;
        }
        remove_empty_or_absent(&self.old_state)?;
        remove_empty_or_absent(&self.old_db)?;
        remove_empty_or_absent(&self.old_builds)?;
        if self.old_log_root.exists() && is_empty_dir(&self.old_log_root)? {
            fs::remove_dir(&self.old_log_root)
                .with_context(|| format!("removing {}", self.old_log_root.display()))?;
        }
        Ok(())
    }
}

fn add_move(moves: &mut Vec<Move>, source: &Path, target: &Path, is_dir: bool) -> Result<()> {
    let meta =
        fs::symlink_metadata(source).with_context(|| format!("inspecting {}", source.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to migrate symlink {}", source.display());
    }
    if is_dir {
        require_directory(source, &meta, "legacy entry")?;
    } else if !meta.is_file() {
        bail!("refusing to migrate non-file {}", source.display());
    }
    if let Ok(target_meta) = fs::symlink_metadata(target) {
        if target_meta.file_type().is_symlink() {
            bail!("refusing to overwrite symlink {}", target.display());
        }
        if !is_dir || (!target_meta.is_dir() && !is_empty_dir(target)?) {
            bail!(
                "refusing to overwrite existing data at {} while migrating {}",
                target.display(),
                source.display()
            );
        }
    }
    moves.push(Move {
        source: source.to_path_buf(),
        target: target.to_path_buf(),
        is_dir,
    });
    Ok(())
}
