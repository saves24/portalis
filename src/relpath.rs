//! Validated relative paths for untrusted input.

use anyhow::{bail, Result};
use std::path::{Path, PathBuf};

/// A relative path that cannot leave the directory it is joined onto.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RelPath {
    path: PathBuf,
    parts: Vec<String>,
}

impl RelPath {
    pub(crate) fn parse(path: impl AsRef<Path>) -> Result<Self> {
        let raw = path.as_ref();
        let text = raw.to_string_lossy();
        if text.is_empty() {
            bail!("relative path is empty");
        }
        if text.contains('\0') {
            bail!("relative path contains NUL: {text:?}");
        }
        if text.contains('\n') {
            bail!("relative path contains a newline: {text:?}");
        }
        if raw.is_absolute() {
            bail!("path is absolute: {text:?}");
        }
        let mut parts = Vec::new();
        for part in text.split('/') {
            match part {
                "" | "." => continue,
                ".." => bail!("path climbs out of its root: {text:?}"),
                other => parts.push(other.to_string()),
            }
        }
        let path = PathBuf::from(parts.join("/"));
        Ok(Self { path, parts })
    }

    pub(crate) fn components(&self) -> impl Iterator<Item = &str> {
        self.parts.iter().map(String::as_str)
    }

    pub(crate) fn as_path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn join_onto(&self, base: &Path) -> PathBuf {
        base.join(&self.path)
    }
}

