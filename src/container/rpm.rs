//! Container installation from an RPM package.
//!
//! The RPM header is read directly; the cpio payload is decompressed with the
//! system decompressor and unpacked by the project's own cpio reader.

use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use super::host::HostIndex;
use super::install::Installed;
use crate::paths::Paths;

pub(crate) fn is_rpm(archive: &Path) -> bool {
    crate::distro::rpm::is_package(archive)
}

pub(crate) fn install(paths: &Paths, archive: &Path, host: &dyn HostIndex) -> Result<Installed> {
    let input = crate::distro::copy_package(archive, "package.rpm", false)?;
    let archive = input.archive.as_path();
    let archive_sha256 = crate::util::sha256_file(archive)
        .with_context(|| format!("hashing {}", archive.display()))?;
    crate::util::set_limits(crate::util::default_limits(&paths.state_dir()));
    crate::distro::rpm::verify_signature(archive)?;
    let package = crate::distro::rpm::read_package(archive)?;
    let metadata = package.metadata.clone();
    let package_root = tempfile::TempDir::new().with_context(|| "creating a package directory")?;
    extract_payload(archive, &package, package_root.path())?;
    super::install::finish_plan(
        paths,
        &metadata,
        archive_sha256,
        host,
        package_root.path(),
        |_| Ok(()),
    )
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
    let compressor = package
        .payload_compressor
        .clone()
        .or_else(|| crate::archive::decompressor(&magic[..read]).map(str::to_string));
    let Some(compressor) = compressor else {
        bail!("unknown RPM payload compression");
    };
    if compressor == "zstd" {
        crate::util::ensure_free_space(destination)?;
        let mut decoder = zstd::stream::read::Decoder::new(file)
            .with_context(|| "starting the Rust zstd payload decoder")?;
        crate::archive::extract_cpio(&mut decoder, destination)?;
        return Ok(());
    }
    let program_name = match compressor.as_str() {
        "gzip" => "gzip",
        "xz" => "xz",
        "bzip2" => "bzip2",
        other => bail!("unsupported RPM payload compressor: {other}"),
    };
    let Some(program) = crate::util::trusted_program(program_name) else {
        bail!("the RPM payload decompressor {program_name} is not available");
    };
    fs::create_dir_all(destination)?;
    crate::util::ensure_free_space(destination)?;
    let mut command = Command::new(program);
    command
        .env_clear()
        .arg("-dc")
        .stdin(Stdio::from(file))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // The decompressor consumes untrusted package bytes; apply the same
    // per-process ceilings as the archive unpack children.
    // Safety: the closure only changes this child between fork and exec.
    unsafe {
        command.pre_exec(crate::util::apply_limits);
    }
    crate::util::require_single_threaded()?;
    let mut child = command
        .spawn()
        .with_context(|| "starting the RPM payload decompressor")?;
    let result = {
        let Some(mut stdout) = child.stdout.take() else {
            bail!("the RPM payload decompressor has no output");
        };
        let result = crate::archive::extract_cpio(&mut stdout, destination);
        if result.is_ok() {
            // Drain trailing cpio padding before waiting for the decompressor.
            let _ = std::io::copy(
                &mut stdout.by_ref().take(16 * 1024 * 1024),
                &mut std::io::sink(),
            );
        }
        result
    };
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child
        .wait()
        .with_context(|| "waiting for the RPM payload decompressor")?;
    result?;
    if !status.success() {
        bail!("the RPM payload decompressor failed with {status}");
    }
    Ok(())
}
