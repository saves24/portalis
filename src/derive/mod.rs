use std::path::PathBuf;

use crate::recipe::Recipe;

mod deb;
mod naming;
mod recipe;

pub(crate) use naming::{raw_binary_identity, split_deb_name, split_name};
pub(crate) use recipe::{for_archive, prebuilt_recipe_text, raw_elf_recipe_text};

/// True when the name carries one of the archive suffixes this can unpack.
pub(crate) fn has_archive_suffix(file_name: &str) -> bool {
    naming::suffix_of(file_name).is_some()
}

/// Archive suffixes we accept for an import, longest first.
const ARCHIVE_SUFFIXES: [&str; 8] = [
    ".tar.zst", ".tar.xz", ".tar.gz", ".tar.bz2", ".tgz", ".tar", ".zip", ".deb",
];

/// A package derived from an archive, plus the stream to unpack.
pub(crate) struct Derived {
    pub recipe: Recipe,
    /// The file to unpack: the archive itself, or the payload of a `.deb`.
    pub payload: PathBuf,
    /// Set when `payload` is a temporary file the caller should remove.
    pub temporary: bool,
    /// Directory holding the temporary payload, removed by the caller.
    pub work: PathBuf,
    /// A build-system marker found near the top of the archive, if any.
    pub source_like: Option<String>,
    /// The payload's top-level names look like a mounted root (`usr`, `etc`,
    /// `opt`, optionally below one wrapper directory).
    pub prebuilt_like: bool,
    /// Debian `Pre-Depends` and `Depends` fields a host install does not enforce.
    pub deb_depends: Vec<String>,
    /// Debian maintainer scripts that are present but not run.
    pub deb_maintainer_scripts: Vec<String>,
}

/// Removes what it registered unless the caller takes the payload over.
#[derive(Default)]
struct TempGuard {
    files: Vec<PathBuf>,
    dir: Option<PathBuf>,
}

impl TempGuard {
    pub(super) fn keep(&mut self, path: PathBuf) {
        self.files.push(path);
    }

    pub(super) fn keep_dir(&mut self, path: PathBuf) {
        self.dir = Some(path);
    }

    pub(super) fn disarm(&mut self) {
        self.files.clear();
        self.dir = None;
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        for path in self.files.drain(..) {
            let _ = std::fs::remove_file(path);
        }
        if let Some(dir) = self.dir.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[cfg(test)]
mod tests;
