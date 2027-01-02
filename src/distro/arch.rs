//! Arch Linux package archive support.
//!
//! An Arch package is a tar archive whose root contains `.PKGINFO` next to the
//! payload. The payload is extracted through the same safe tar reader used for
//! Debian data archives.

use anyhow::{bail, Result};
use std::path::Path;

use crate::store::plan::PackageMetadata;

const SUFFIXES: [&str; 5] = [
    ".pkg.tar.zst",
    ".pkg.tar.xz",
    ".pkg.tar.gz",
    ".pkg.tar.bz2",
    ".pkg.tar",
];

pub(crate) fn is_package(archive: &Path) -> bool {
    let Some(name) = archive.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
}

pub(crate) fn parse_pkginfo(text: &str) -> Result<PackageMetadata> {
    let mut name = None;
    let mut version = None;
    let mut depends = Vec::new();
    let mut provides = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((field, value)) = line.split_once('=') else {
            continue;
        };
        let field = field.trim();
        let value = value.trim();
        match field {
            "pkgname" => name = Some(value.to_string()),
            "pkgver" => version = Some(value.to_string()),
            "depend" => match crate::distro::pacman::parse_dependency(value) {
                Some(dependency) => depends.push(dependency),
                None => bail!("invalid Arch dependency: {value:?}"),
            },
            "provide" => {
                if let Some(name) = value.split('=').next() {
                    let name = name.trim();
                    if !name.is_empty() {
                        provides.push(name.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    let name = name.ok_or_else(|| anyhow::anyhow!(".PKGINFO has no pkgname"))?;
    let version = version.ok_or_else(|| anyhow::anyhow!(".PKGINFO has no pkgver"))?;
    if crate::recipe::PackageName::parse(&name).is_err() {
        bail!("invalid Arch package name: {name:?}");
    }
    if version.is_empty()
        || version.contains('/')
        || version.contains('\\')
        || version.contains("..")
        || version
            .chars()
            .any(|character| char::is_control(character) || character.is_whitespace())
    {
        bail!("invalid Arch package version");
    }
    Ok(PackageMetadata {
        name,
        version,
        depends,
        provides,
    })
}

