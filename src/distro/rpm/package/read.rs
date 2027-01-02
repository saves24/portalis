//! RPM package file reading.

use anyhow::{bail, Context, Result};
use std::io::{Read, Seek};
use std::path::Path;

use super::constants::*;
use super::files::parse_files;
use super::header::{read_header, skip_alignment};
use super::metadata::{parse_identity, parse_provide_names, parse_provides, parse_requires};
use super::scripts::{parse_scripts, parse_triggers, retain_satisfied_depends};
use super::types::RpmPackage;
use crate::store::plan::PackageMetadata;

pub(crate) fn is_package(archive: &Path) -> bool {
    archive
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(".rpm"))
}

pub(crate) fn read_package(archive: &Path) -> Result<RpmPackage> {
    let mut file =
        std::fs::File::open(archive).with_context(|| format!("opening {}", archive.display()))?;
    let mut lead = [0u8; 96];
    file.read_exact(&mut lead)
        .with_context(|| format!("reading the RPM lead of {}", archive.display()))?;
    if lead[..4] != RPM_LEAD {
        bail!("{} is not an RPM package", archive.display());
    }
    let (_, signature_size) = read_header(&mut file)?;
    skip_alignment(&mut file, signature_size)?;
    let (header, _main_size) = read_header(&mut file)?;
    let payload_offset = file
        .stream_position()
        .with_context(|| format!("locating the payload of {}", archive.display()))?;
    let payload_format = header
        .string(TAG_PAYLOADFORMAT)
        .unwrap_or_else(|| "cpio".into());
    if payload_format != "cpio" {
        bail!("unsupported RPM payload format: {payload_format}");
    }
    let payload_compressor = header.string(TAG_PAYLOADCOMPRESSOR);
    let (name, version) = parse_identity(&header)?;
    let mut depends = parse_requires(&header);
    let provides = parse_provides(&header);
    let provide_names = parse_provide_names(&header);
    let scripts = parse_scripts(&header);
    let triggers = parse_triggers(&header);
    let files = parse_files(&header)?;
    retain_satisfied_depends(&mut depends, &provides, &scripts, &name, &files);
    let file_capabilities = header.file_capabilities(&files)?;
    Ok(RpmPackage {
        metadata: PackageMetadata {
            name,
            version,
            depends,
            provides: provide_names,
        },
        provides,
        payload_offset,
        payload_compressor,
        scripts,
        triggers,
        files,
        file_capabilities,
    })
}
