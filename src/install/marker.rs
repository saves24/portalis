//! Root-owned files that mark an in-progress recovery operation.

use anyhow::Result;
use std::fs;
use std::io::Write;
use std::path::PathBuf;

use crate::paths::Paths;

/// A marker file whose lifetime is controlled by a write transaction.
struct RecoveryMarker {
    path: Option<PathBuf>,
    keep_on_drop: bool,
}

impl RecoveryMarker {
    fn start(paths: &Paths, name: &str, label: &str, keep_on_drop: bool) -> Result<Self> {
        let path = paths.state_dir().join(name);
        let mut file = crate::util::open_private(&path)?;
        file.write_all(format!("{label}\n").as_bytes())?;
        file.sync_all()?;
        crate::util::sync_dir(&paths.state_dir())?;
        Ok(Self {
            path: Some(path),
            keep_on_drop,
        })
    }

    fn finish(mut self) {
        self.clear();
    }

    fn keep(mut self) {
        self.path.take();
    }

    fn clear(&mut self) {
        if let Some(path) = self.path.take() {
            if fs::remove_file(&path).is_ok() {
                if let Some(dir) = path.parent() {
                    let _ = crate::util::sync_dir(dir);
                }
            }
        }
    }
}

impl Drop for RecoveryMarker {
    fn drop(&mut self) {
        if !self.keep_on_drop {
            self.clear();
        }
    }
}

/// Marks an activation in progress.
pub(crate) struct ActivationMarker(RecoveryMarker);

impl ActivationMarker {
    pub(crate) fn start(paths: &Paths, name: &str, version: &str) -> Result<Self> {
        RecoveryMarker::start(
            paths,
            crate::paths::ACTIVATING_MARKER,
            &format!("{name} {version}"),
            false,
        )
        .map(Self)
    }

    pub(crate) fn keep(self) {
        self.0.keep();
    }

    pub(crate) fn finish(self) {
        self.0.finish();
    }
}
