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
        if std::thread::panicking() {
            // A panic has to leave the marker (and the journal it labels) for
            // recovery on the next write, whether the build unwinds or aborts.
            return;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> (tempfile::TempDir, Paths) {
        let dir = tempfile::tempdir().expect("temp dir");
        let paths = Paths::at(dir.path());
        paths.ensure_layout().expect("layout");
        (dir, paths)
    }

    #[test]
    fn a_finished_activation_removes_its_marker() {
        let (_dir, paths) = scratch();
        let path = paths.activation_marker();
        let marker = ActivationMarker::start(&paths, "app", "1.0").expect("marker");
        assert!(path.exists(), "the activation marker was not created");
        marker.finish();
        assert!(!path.exists(), "the activation marker was not removed");
    }

    #[test]
    fn a_panicking_activation_keeps_its_marker() {
        let (_dir, paths) = scratch();
        let path = paths.activation_marker();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _marker = ActivationMarker::start(&paths, "app", "1.0").expect("marker");
            panic!("simulated");
        }));
        assert!(result.is_err(), "the simulated panic did not unwind");
        assert!(path.exists(), "a panic removed the recovery marker");
    }
}
