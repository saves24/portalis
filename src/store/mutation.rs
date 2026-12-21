//! A durable record for store launcher rewrites.

use anyhow::{Context, Result};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::install::journal::{Entry, Previous};
use crate::install::operations::OperationJournal;
use crate::paths::Paths;

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Records each launcher a store mutation is about to replace, so a later
/// write command can put the old files back after an interrupted mutation.
pub(crate) struct MutationJournal {
    journal: OperationJournal,
    backups: Vec<PathBuf>,
}

impl MutationJournal {
    pub(crate) fn begin(paths: &Paths, label: &str, stores: &[String]) -> Result<Self> {
        let journals = paths.journals_dir();
        if !journals.exists() {
            fs::create_dir_all(&journals)
                .with_context(|| format!("creating {}", journals.display()))?;
            fs::set_permissions(&journals, fs::Permissions::from_mode(0o750))
                .with_context(|| format!("setting permissions on {}", journals.display()))?;
        }
        let journal = OperationJournal::begin(paths, label, stores)?;
        Ok(Self {
            journal,
            backups: Vec::new(),
        })
    }

    /// Records one launcher before it is changed. The backup lives below the
    /// private backup root and is restored by the normal operation replay.
    pub(crate) fn record(&mut self, paths: &Paths, live: &Path) -> Result<()> {
        let body = crate::store::install::read_optional_entry(live)?;
        let previous = match body {
            Some(body) => {
                let metadata = fs::symlink_metadata(live)
                    .with_context(|| format!("reading {}", live.display()))?;
                if !metadata.file_type().is_file() {
                    anyhow::bail!("launcher is not a regular file: {}", live.display());
                }
                let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
                let backup = paths
                    .backup_root()
                    .join("store-mutations")
                    .join(format!("{}-{sequence}", std::process::id()));
                if let Some(parent) = backup.parent() {
                    crate::install::ensure_private_dir(&paths.backup_root(), parent)?;
                }
                let mut file = crate::util::create_private(&backup)?;
                file.write_all(&body)
                    .with_context(|| format!("writing {}", backup.display()))?;
                file.sync_all()
                    .with_context(|| format!("flushing {}", backup.display()))?;
                drop(file);
                fs::set_permissions(&backup, fs::Permissions::from_mode(metadata.mode() & 0o777))
                    .with_context(|| format!("setting permissions on {}", backup.display()))?;
                if let Some(parent) = backup.parent() {
                    crate::util::sync_dir(parent)?;
                }
                self.backups.push(backup.clone());
                Previous::Displaced {
                    backup: backup.to_string_lossy().to_string(),
                }
            }
            None => Previous::MissingFile,
        };
        self.journal.record(&Entry {
            path: crate::store::install::logical_path(paths, live),
            previous,
        })
    }

    pub(crate) fn journal_path(&self) -> &Path {
        self.journal.journal_path()
    }

    pub(crate) fn commit(self) -> Result<()> {
        let Self { journal, backups } = self;
        journal.commit()?;
        for backup in &backups {
            if let Err(error) = fs::remove_file(backup) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    crate::util::warn(format_args!(
                        "the old launcher backup {} was kept: {error}",
                        backup.display()
                    ));
                }
            }
        }
        Ok(())
    }
}
