//! Store installation from an RPM package.
//!
//! The RPM header is read directly; the cpio payload is decompressed with the
//! system decompressor and unpacked by the project's own cpio reader.

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::process::Stdio;

use super::host::HostIndex;
use super::install::Installed;
use super::plan::PackageMetadata;
use crate::paths::Paths;

pub(crate) fn is_rpm(archive: &Path) -> bool {
    crate::distro::rpm::is_package(archive)
}

pub(crate) fn install(
    paths: &Paths,
    archive: &Path,
    archive_sha256: &str,
    host: &dyn HostIndex,
    mode: &super::lifecycle::LifecycleMode,
    _lock: &crate::util::WriteLock,
) -> Result<Installed> {
    let (package, input) = read_package(archive)?;
    let metadata = package.metadata.clone();
    if let Some(installed) = super::install::reuse_same_version_store(
        paths,
        &metadata.name,
        &metadata.version,
        archive_sha256,
        _lock,
    )? {
        return Ok(installed);
    }
    super::install::preflight_native_dependencies(&metadata, super::PackageFormat::Rpm, host)?;
    let lifecycle = super::lifecycle::inspect_rpm_lifecycle(&package);
    let package_root = tempfile::TempDir::new().with_context(|| "creating a package directory")?;
    extract_payload(input.archive.as_path(), &package, package_root.path())?;
    let declared = declared_metadata(&package);
    super::install::finish_plan(
        paths,
        &metadata,
        archive_sha256.to_string(),
        host,
        package_root.path(),
        declared,
        |plan| {
            plan.package_lifecycle = vec![lifecycle];
            Ok(())
        },
        mode,
        _lock,
    )
}

fn declared_metadata(package: &crate::distro::rpm::RpmPackage) -> super::payload::PayloadMetadata {
    let mut metadata = super::payload::PayloadMetadata::new();
    for file in &package.files {
        let kind = file.mode & 0o170000;
        if !matches!(kind, 0o100000 | 0o040000 | 0o120000) {
            continue;
        }
        metadata.insert(
            file.path.clone(),
            super::payload::DeclaredPayloadMetadata {
                mode: file.mode & 0o7777,
                capability: package.file_capabilities.get(&file.path).cloned(),
            },
        );
    }
    metadata
}

pub(crate) fn read_metadata(archive: &Path) -> Result<PackageMetadata> {
    let (package, _input) = read_package(archive)?;
    Ok(package.metadata)
}

/// Inspects the lifecycle hooks of an RPM package without installing it.
pub(crate) fn read_lifecycle(archive: &Path) -> Result<super::lifecycle::PackageLifecycle> {
    let (package, _input) = read_package(archive)?;
    Ok(super::lifecycle::inspect_rpm_lifecycle(&package))
}

pub(crate) fn provides(archive: &Path) -> Result<Vec<super::depends::Dependency>> {
    let (package, _input) = read_package(archive)?;
    Ok(package.provides)
}

pub(crate) fn extract_package(archive: &Path, destination: &Path) -> Result<PackageMetadata> {
    let (package, input) = read_package(archive)?;
    let metadata = package.metadata.clone();
    extract_payload(input.archive.as_path(), &package, destination)?;
    Ok(metadata)
}

fn read_package(
    archive: &Path,
) -> Result<(crate::distro::rpm::RpmPackage, crate::distro::PackageCopy)> {
    let input = crate::distro::copy_package(archive, "package.rpm")?;
    let copied = input.archive.as_path();
    crate::util::set_limits(crate::util::default_limits(&std::env::temp_dir()));
    let package = crate::distro::rpm::read_package(copied)?;
    // Keep the private copy used for RPM parsing alive until the caller has
    // extracted its payload. The caller's mutable path is never read after
    // this point.
    Ok((package, input))
}

fn extract_payload(
    archive: &Path,
    package: &crate::distro::rpm::RpmPackage,
    destination: &Path,
) -> Result<()> {
    let mut file =
        std::fs::File::open(archive).with_context(|| format!("opening {}", archive.display()))?;
    file.seek(SeekFrom::Start(package.payload_offset))?;
    let mut magic = [0u8; 6];
    let read = file.read(&mut magic)?;
    file.seek(SeekFrom::Start(package.payload_offset))?;
    if read >= 6 && (magic.starts_with(b"070701") || magic.starts_with(b"070702")) {
        crate::util::ensure_free_space(destination)?;
        crate::archive::extract_cpio(&mut file, destination)?;
        return Ok(());
    }
    if read >= 6 && magic == *b"07070X" {
        crate::util::ensure_free_space(destination)?;
        crate::archive::extract_stripped_cpio(&mut file, destination, &package.files)?;
        return Ok(());
    }
    let compressor = package
        .payload_compressor
        .clone()
        .or_else(|| crate::archive::decompressor(&magic[..read]).map(str::to_string));
    let Some(compressor) = compressor else {
        bail!("unknown RPM payload compression");
    };
    let program_name = match compressor.as_str() {
        "zstd" => "zstd",
        "gzip" => "gzip",
        "xz" => "xz",
        "bzip2" => "bzip2",
        other => bail!("unsupported RPM payload compressor: {other}"),
    };
    // Verify the RPM payload decompressor is available.
    if crate::util::trusted_program(program_name).is_none() {
        bail!("the RPM payload decompressor {program_name} is not available");
    }
    fs::create_dir_all(destination)?;
    crate::util::ensure_free_space(destination)?;
    let mut child = crate::archive::spawn_decompressor(
        program_name,
        Stdio::from(file),
        Stdio::piped(),
        Stdio::piped(),
        None,
    )
    .with_context(|| "starting the RPM payload decompressor")?;
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        bail!("the RPM payload decompressor has no output");
    };
    let stderr_thread = child.stderr.take().map(|mut stderr| {
        std::thread::spawn(move || {
            let mut text = String::new();
            let mut buffer = [0u8; 8192];
            loop {
                match stderr.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        if text.len() < 64 * 1024 {
                            let remaining = 64 * 1024 - text.len();
                            text.push_str(&String::from_utf8_lossy(&buffer[..read.min(remaining)]));
                        }
                    }
                    Err(_) => break,
                }
            }
            text
        })
    });
    let mut prefix = [0u8; 6];
    let mut prefix_read = 0usize;
    while prefix_read < prefix.len() {
        let read = stdout
            .read(&mut prefix[prefix_read..])
            .context("reading the RPM payload header")?;
        if read == 0 {
            break;
        }
        prefix_read += read;
    }
    let stripped = prefix_read == prefix.len() && &prefix == b"07070X";
    let legacy = prefix_read == prefix.len() && (&prefix == b"070701" || &prefix == b"070702");
    let result = if stripped {
        let mut stream = std::io::Cursor::new(&prefix[..prefix_read]).chain(&mut stdout);
        crate::archive::extract_stripped_cpio(&mut stream, destination, &package.files)
    } else if legacy {
        let mut stream = std::io::Cursor::new(&prefix[..prefix_read]).chain(&mut stdout);
        crate::archive::extract_cpio(&mut stream, destination)
    } else {
        Err(anyhow::anyhow!(
            "RPM payload has an unsupported cpio magic: {:?}",
            String::from_utf8_lossy(&prefix[..prefix_read])
        ))
    };
    let tail_error = if result.is_ok() {
        match drain_decompressor_tail(&mut stdout) {
            Ok(()) => None,
            Err(error) => {
                // The decompressor may still be writing into a full pipe. Kill
                // it before waiting, or the child and parent can wait forever.
                let _ = child.kill();
                Some(error)
            }
        }
    } else {
        let _ = child.kill();
        None
    };
    let status = child
        .wait()
        .with_context(|| "waiting for the RPM payload decompressor")?;
    let stderr = stderr_thread
        .and_then(|thread| thread.join().ok())
        .unwrap_or_default();
    if let Some(error) = tail_error {
        let detail = stderr.trim();
        if detail.is_empty() {
            return Err(error);
        }
        return Err(error).context(detail.to_string());
    }
    result?;
    if !status.success() {
        let detail = stderr.trim();
        if detail.is_empty() {
            bail!("the RPM payload decompressor failed with {status}");
        }
        bail!("the RPM payload decompressor failed with {status}: {detail}");
    }
    Ok(())
}

/// Reads at most the allowed amount of cpio trailer padding from the
/// decompressor. More output after the cpio stream means a malformed or
/// hostile package; stop before waiting on a child blocked by a full pipe.
fn drain_decompressor_tail(stream: &mut impl Read) -> Result<()> {
    const LIMIT: u64 = 16 * 1024 * 1024;
    let mut sink = std::io::sink();
    let copied = std::io::copy(&mut stream.take(LIMIT + 1), &mut sink)
        .context("reading the RPM payload trailer")?;
    if copied > LIMIT {
        bail!("the RPM payload has more than {LIMIT} bytes of trailing data");
    }
    Ok(())
}

