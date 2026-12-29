//! Exporting installed stores as a portable bundle archive.

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

use super::{BundleMeta, BUNDLE_FORMAT, BUNDLE_SCHEMA};
use crate::paths::Paths;
use crate::store::layout::StoreEntry;

/// Exports `software` and its installed dependency closure as a
/// `<name>-<version>.portalis-bundle` archive (or at `output` when given).
pub(crate) fn export(paths: &Paths, software: &str, output: Option<&Path>) -> Result<PathBuf> {
    let entries = crate::bundle::closure::resolve_export_closure(paths, software)?;
    let Some(root) = entries.iter().rev().find(|entry| entry.name() == software) else {
        bail!("export root {software:?} is missing from the resolved closure");
    };
    if root.version().is_empty() {
        bail!("export root {software:?} has an empty version");
    }

    let dest = match output {
        Some(path) => path.to_path_buf(),
        None => {
            safe_filename_part(software, "software name")?;
            safe_filename_part(root.version(), "version")?;
            std::env::current_dir()
                .with_context(|| "resolving the current directory")?
                .join(format!("{software}-{}.portalis-bundle", root.version()))
        }
    };

    prepare_destination(&dest)?;
    let parent = dest
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let progress = crate::progress::start_bundle(software, root.version(), paths.is_user(), false);
    let result = build_bundle(paths, &entries, &dest, &parent, software);
    if result.is_ok() {
        progress.finish();
    }
    // On error the guard's Drop reports the failure state.
    result
}

/// Rejects path separators and control characters in a filename fragment.
fn safe_filename_part(value: &str, label: &str) -> Result<()> {
    if value
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '\\'))
    {
        bail!("{label} {value:?} is not safe to use in a bundle file name");
    }
    Ok(())
}

/// Validates the target location: no existing file (symlinks count) and a
/// parent directory that exists or can be created.
fn prepare_destination(dest: &Path) -> Result<()> {
    if dest.symlink_metadata().is_ok() {
        bail!("output already exists: {}", dest.display());
    }
    let Some(parent) = dest
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(());
    };
    if let Err(error) = std::fs::create_dir_all(parent) {
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(error)
                .with_context(|| format!("creating bundle output directory {}", parent.display()));
        }
    }
    if !parent.is_dir() {
        bail!(
            "bundle output parent {} is not a directory",
            parent.display()
        );
    }
    Ok(())
}

/// Stages the store trees and manifest, then packs them with a trusted
/// `tar` plus a compressor, landing the archive via a non-overwriting
/// hard link.
fn build_bundle(
    paths: &Paths,
    entries: &[StoreEntry],
    dest: &Path,
    parent: &Path,
    software: &str,
) -> Result<PathBuf> {
    let stores_root = crate::store::layout::stores(paths);

    let staging = tempfile::Builder::new()
        .prefix(".portalis-bundle-")
        .tempdir_in(parent)
        .with_context(|| format!("creating bundle staging directory in {}", parent.display()))?;
    let staging_path = staging.path();

    // Copy store trees, dependency-first.
    crate::progress::enter_phase(0);
    let mut rel_paths = Vec::with_capacity(entries.len());
    for entry in entries {
        let rel = entry.path.strip_prefix(&stores_root).with_context(|| {
            format!(
                "store {} is outside the store root {}",
                entry.path.display(),
                stores_root.display()
            )
        })?;
        ensure_safe_rel_path(rel)?;
        let target = staging_path.join("stores").join(rel);
        if let Some(dir) = target.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        crate::archive::copy_tree(&entry.path, &target)
            .with_context(|| format!("copying store {}", entry.path.display()))?;
        let rel_string = rel
            .components()
            .filter_map(|c| match c {
                Component::Normal(p) => Some(p.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/");
        rel_paths.push(format!("stores/{rel_string}"));
    }

    // Write the manifest.
    crate::progress::enter_phase(1);
    let meta = BundleMeta {
        format: BUNDLE_FORMAT.to_string(),
        schema: BUNDLE_SCHEMA,
        root: software.to_string(),
        stores: rel_paths,
    };
    meta.validate()?;
    let manifest_path = staging_path.join("bundle.json");
    let manifest_bytes = serde_json::to_vec_pretty(&meta).context("serializing bundle.json")?;
    let mut file = std::fs::File::create(&manifest_path)
        .with_context(|| format!("creating {}", manifest_path.display()))?;
    file.write_all(&manifest_bytes)
        .with_context(|| format!("writing {}", manifest_path.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing {}", manifest_path.display()))?;

    // Pack with trusted tar and a compressor.
    crate::progress::enter_phase(2);
    let tar = crate::util::trusted_program("tar")
        .context("a trusted `tar` is required to build the bundle but was not found")?;
    let (compressor, args): (std::path::PathBuf, Vec<&'static str>) =
        if let Some(zstd) = crate::util::trusted_program("zstd") {
            (zstd, vec!["-q", "-c"])
        } else if let Some(gzip) = crate::util::trusted_program("gzip") {
            (gzip, vec!["-c"])
        } else {
            bail!(
                "neither a trusted `zstd` nor a trusted `gzip` is available to \
             compress the bundle"
            );
        };

    let temp_file = tempfile::NamedTempFile::new_in(parent).with_context(|| {
        format!(
            "creating the temporary bundle output in {}",
            parent.display()
        )
    })?;
    let temp_path = temp_file.path().to_path_buf();
    pack_and_land(
        &tar,
        &compressor,
        &args,
        staging_path,
        &temp_file,
        &temp_path,
        dest,
    )?;

    let _ = temp_file.close();
    Ok(dest.to_path_buf())
}

/// Runs `tar -cf - bundle.json stores` piped into the compressor, writes the
/// stream to the temporary file, then hard-links it onto `dest` without
/// overwriting.
fn pack_and_land(
    tar: &Path,
    compressor: &Path,
    args: &[&str],
    staging_path: &Path,
    temp_file: &tempfile::NamedTempFile,
    temp_path: &Path,
    dest: &Path,
) -> Result<()> {
    let compressor_label = compressor
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("compressor");

    let pack_result = (|| -> Result<()> {
        let mut tar_child = Command::new(tar)
            .arg("-C")
            .arg(staging_path)
            .arg("-cf")
            .arg("-")
            .arg("bundle.json")
            .arg("stores")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("spawning {}", tar.display()))?;
        let mut tar_stdout = tar_child.stdout.take().expect("piped stdout");
        let mut tar_stderr = tar_child.stderr.take().expect("piped stderr");
        let mut pack_child = Command::new(compressor)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::from(temp_file.as_file().try_clone()?))
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("spawning {compressor_label}"))?;
        let mut pack_stdin = pack_child.stdin.take().expect("piped stdin");

        let mut pump_error: Option<std::io::Error> = None;
        let mut buffer = [0u8; 64 * 1024];
        loop {
            match tar_stdout.read(&mut buffer) {
                Ok(0) => break,
                Ok(len) => {
                    if pack_stdin.write_all(&buffer[..len]).is_err() || pack_stdin.flush().is_err()
                    {
                        break;
                    }
                }
                Err(error) => {
                    pump_error = Some(error);
                    break;
                }
            }
        }
        drop(pack_stdin);

        let pack_status = pack_child
            .wait()
            .with_context(|| format!("waiting for {compressor_label}"))?;
        let tar_status = tar_child.wait().context("waiting for tar")?;
        if pump_error.is_some() {
            let _ = pack_child.kill();
        }
        let mut stderr_text = String::new();
        let _ = std::io::Read::read_to_string(&mut tar_stderr, &mut stderr_text);
        if !tar_status.success() {
            bail!(
                "tar failed with status {tar_status}: {}",
                stderr_text.trim()
            );
        }
        if !pack_status.success() {
            bail!("{compressor_label} failed with status {pack_status}");
        }
        Ok(())
    })();

    pack_result?;

    temp_file.as_file().sync_all().with_context(|| {
        format!(
            "syncing the temporary bundle output {}",
            temp_path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(temp_path, std::fs::Permissions::from_mode(0o644))
            .with_context(|| format!("setting permissions 0o644 on {}", temp_path.display()))?;
    }
    match std::fs::hard_link(temp_path, dest) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!("output already exists: {}", dest.display());
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("hard-linking the bundle into {}", dest.display()));
        }
    }
    // The file is kept under its final name; only the temporary name is
    // removed. The staging tempdir is cleaned up when it drops.
    let _ = std::fs::remove_file(temp_path);
    Ok(())
}

/// Rejects absolute paths and any `..` component in a store-relative path.
fn ensure_safe_rel_path(rel: &Path) -> Result<()> {
    if rel.is_absolute() {
        bail!("store path {:?} must be relative to the store root", rel);
    }
    for component in rel.components() {
        match component {
            Component::ParentDir => {
                bail!("store path {:?} escapes the store root", rel);
            }
            Component::Normal(_) | Component::CurDir => {}
            _ => bail!("store path {:?} contains an invalid component", rel),
        }
    }
    Ok(())
}
