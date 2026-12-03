use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use crate::paths::Paths;
use crate::recipe::BuildManifest;
use crate::util;

mod deps;
mod ownership;
mod prepare;
mod store;

/// What a completed staging run produced: the store, its manifest and log.
pub struct BuildOutcome {
    pub store_path: PathBuf,
    pub manifest: BuildManifest,
    pub log_path: PathBuf,
}

pub(crate) use deps::{dep_include_dirs, dep_lib_dirs, dep_pkgconfig_dirs, dep_prefix_dirs};
use ownership::normalise_owner;
pub(crate) use prepare::{identify, install_binary, seal, SealInputs};

pub(crate) struct Plan {
    pub(crate) source: fs::File,
    pub(crate) source_sha: String,
    pub(crate) recipe_sha: String,
    pub(crate) log: fs::File,
    pub(crate) log_path: PathBuf,
    pub(crate) store_path: PathBuf,
    pub(crate) rpath: Vec<String>,
}

pub(crate) enum Identified {
    Reuse(Box<BuildOutcome>),
    Fresh(Plan),
}

pub(crate) fn expose_etc(store_path: &Path, name: &str, paths: &Paths) -> Result<()> {
    let Some(store_name) = store_path.file_name() else {
        bail!("the store path has no name: {}", store_path.display());
    };
    let link = paths.store_etc().join(name);
    if !store_path.join("etc").is_dir() {
        match std::fs::remove_file(&link) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("removing the previous /etc link"),
        }
        return Ok(());
    }
    match std::fs::remove_file(&link) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("removing the previous /etc link"),
    }
    let target = format!("../packages/{}/etc", store_name.to_string_lossy());
    std::os::unix::fs::symlink(&target, &link)
        .with_context(|| format!("linking {} to {}", link.display(), target))?;
    Ok(())
}

/// The account that unpacks archives and applies patches.
///
/// `PORTALIS_ROOT_BUILD` removes the drop; a root invocation then unpacks as
/// root.
pub(crate) fn unpack_user() -> Option<(u32, u32)> {
    if crate::util::root_env_flag("PORTALIS_ROOT_BUILD") {
        return None;
    }
    Some((util::BUILD_UID, util::BUILD_GID))
}

pub(crate) fn build_user() -> Option<(u32, u32)> {
    if crate::util::root_env_flag("PORTALIS_ROOT_BUILD") {
        return None;
    }
    // root is the account inside the bubblewrap namespaces. Every other
    // confinement runs in the host namespaces with the lowered account.
    if crate::util::sandbox_enabled() {
        Some((0, 0))
    } else {
        Some((util::BUILD_UID, util::BUILD_GID))
    }
}

#[cfg(test)]
mod marker_tests {
    use super::store::{marker_digest_for, marker_tree_for, store_exists};

    #[test]
    fn a_store_path_symlink_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).expect("outside");
        let link = dir.path().join("store");
        std::os::unix::fs::symlink(&outside, &link).expect("link");
        let error = store_exists(&link).expect_err("a symlink store was accepted");
        assert!(
            error.to_string().contains("symlink"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_marker_decides_reuse_only_with_a_well_formed_digest_for_this_recipe() {
        let sha = "a".repeat(64);
        let digest = "b".repeat(64);
        let full = crate::archive::marker_text(&sha, &digest, &digest);
        assert_eq!(marker_digest_for(&full, &sha), Some(digest.clone()));
        assert_eq!(marker_tree_for(&full, &sha), Some(digest.clone()));

        let no_digest = format!("recipe {sha}\n");
        assert!(
            marker_digest_for(&no_digest, &sha).is_none(),
            "a marker without a digest was accepted"
        );
        let short = crate::archive::marker_text(&sha, "abc", &digest);
        assert!(
            marker_digest_for(&short, &sha).is_none(),
            "a digest that is not 64 characters was accepted"
        );
        let not_hex = crate::archive::marker_text(&sha, &"z".repeat(64), &digest);
        assert!(
            marker_digest_for(&not_hex, &sha).is_none(),
            "a digest that is not hexadecimal was accepted"
        );
        assert!(
            marker_digest_for(&full, &"c".repeat(64)).is_none(),
            "a marker written for another recipe was accepted"
        );
    }
}

#[cfg(test)]
mod dependency_layout_tests {
    use super::dep_lib_dirs;

    #[test]
    fn a_dependency_reports_every_library_directory_it_installed() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("usr/lib64")).expect("lib64");
        std::fs::write(dir.path().join("usr/lib64/libexample.so"), b"").expect("library");
        let found = dep_lib_dirs(dir.path());
        assert_eq!(found, vec![dir.path().join("usr/lib64")]);
    }

    #[test]
    fn a_dependency_library_directory_is_found_below_any_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("opt/thing/lib")).expect("lib");
        std::fs::write(dir.path().join("opt/thing/lib/libthing.so"), b"").expect("library");
        let found = dep_lib_dirs(dir.path());
        assert_eq!(found, vec![dir.path().join("opt/thing/lib")]);
    }

    #[test]
    fn a_dependency_library_directory_is_found_below_a_deep_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("opt/vendor/product/lib")).expect("lib");
        std::fs::write(dir.path().join("opt/vendor/product/lib/libproduct.so"), b"")
            .expect("library");
        let found = dep_lib_dirs(dir.path());
        assert_eq!(found, vec![dir.path().join("opt/vendor/product/lib")]);
    }

    #[test]
    fn a_dependency_without_a_library_directory_falls_back_to_usr_lib() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(dep_lib_dirs(dir.path()), vec![dir.path().join("usr/lib")]);
    }
}
