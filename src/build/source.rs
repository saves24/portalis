//! Unpacking the source archive and describing the paths the build must not
//! leak.
use anyhow::{bail, Context, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::archive::{unpack_archive, validate_source_symlinks};
use crate::recipe::Recipe;
use crate::util;
use crate::util::sandbox::BUILD_ROOT;

/// Unpacks the archive, fixes ownership and resolves the source directory.
pub(super) fn unpack_source(
    recipe: &Recipe,
    source: &mut fs::File,
    work: &Path,
    creds: Option<(u32, u32)>,
    log: &mut fs::File,
) -> Result<PathBuf> {
    let unpack = work.join("src");
    fs::create_dir_all(&unpack).context("creating the unpack directory")?;
    if let Some((uid, gid)) = creds {
        util::chown_tree(work, uid, gid).context("chowning the build directory")?;
    }

    unpack_archive(source, &unpack, creds, log)?;
    validate_source_symlinks(&unpack).context("validating archive symlinks")?;
    if let Some((uid, gid)) = creds {
        util::chown_tree(&unpack, uid, gid).context("chowning the unpacked source")?;
        writeln!(log, "build user {}:{}", uid, gid)?;
    }

    let srcdir = match recipe.source.dir.as_str() {
        "" if has_root_source_marker(&unpack) => unpack.clone(),
        "" => util::single_directory(&unpack).context("finding the archive top-level directory")?,
        dir => unpack.join(dir),
    };
    if !srcdir.is_dir() {
        bail!("source directory not found: {}", srcdir.display());
    }
    // Links are checked again against the build tree.
    validate_source_symlinks(&srcdir).context("validating archive symlinks")?;
    Ok(srcdir)
}

fn has_root_source_marker(directory: &Path) -> bool {
    [
        "configure",
        "configure.ac",
        "Cargo.toml",
        "meson.build",
        "Makefile",
        "makefile",
        "GNUmakefile",
        "Makefile.am",
        "CMakeLists.txt",
        "setup.py",
        "pyproject.toml",
        "go.mod",
        "build.sh",
    ]
    .iter()
    .any(|name| directory.join(name).is_file())
}

/// Compiler mappings: the workspace to the sandbox build root.
pub(super) fn flag_mappings(work: &Path) -> Vec<(String, String)> {
    vec![(work.to_string_lossy().to_string(), BUILD_ROOT.to_string())]
}
