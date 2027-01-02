//! RPM package identity and dependency metadata parsing.

use anyhow::{bail, Result};

use super::super::dependency::parse_require;
use super::constants::*;
use super::header::Header;
use crate::store::depends::Dependency;

pub(super) fn parse_identity(header: &Header) -> Result<(String, String)> {
    let name = header
        .string(TAG_NAME)
        .ok_or_else(|| anyhow::anyhow!("RPM header has no NAME"))?;
    let version = header
        .string(TAG_VERSION)
        .ok_or_else(|| anyhow::anyhow!("RPM header has no VERSION"))?;
    let release = header.string(TAG_RELEASE).unwrap_or_default();
    let epoch = header
        .int32_array(TAG_EPOCH)
        .and_then(|values| values.first().copied())
        .unwrap_or(0);
    if crate::recipe::PackageName::parse(&name).is_err() {
        bail!("invalid RPM package name: {name:?}");
    }
    let version = if release.is_empty() {
        version
    } else {
        format!("{version}-{release}")
    };
    let version = if epoch > 0 {
        format!("{epoch}:{version}")
    } else {
        version
    };
    if version.is_empty()
        || version.contains('/')
        || version.contains('\\')
        || version.contains("..")
        || version
            .chars()
            .any(|character| char::is_control(character) || character.is_whitespace())
    {
        bail!("invalid RPM package version");
    }
    Ok((name, version))
}

pub(super) fn parse_requires(header: &Header) -> Vec<Dependency> {
    let names = header.string_array(TAG_REQUIRENAME).unwrap_or_default();
    let flags = header.int32_array(TAG_REQUIREFLAGS).unwrap_or_default();
    let versions = header.string_array(TAG_REQUIREVERSION).unwrap_or_default();
    let mut depends = Vec::new();
    for (index, name) in names.into_iter().enumerate() {
        let flag = flags.get(index).copied().unwrap_or(0);
        let version = versions.get(index).cloned().unwrap_or_default();
        let text = match (flag & 0x0e, version.is_empty()) {
            (_, true) => name,
            (0x02, false) => format!("{name} < {version}"),
            (0x04, false) => format!("{name} > {version}"),
            (0x08, false) => format!("{name} = {version}"),
            (0x06, false) => format!("{name} <> {version}"),
            (0x0a, false) => format!("{name} <= {version}"),
            (0x0c, false) => format!("{name} >= {version}"),
            _ => continue,
        };
        if let Some(dependency) = parse_require(&text) {
            depends.push(dependency);
        }
    }
    depends
}

pub(super) fn parse_provides(header: &Header) -> Vec<Dependency> {
    let provide_names = header.string_array(TAG_PROVIDENAME).unwrap_or_default();
    let provide_flags = header.int32_array(TAG_PROVIDEFLAGS).unwrap_or_default();
    let provide_versions = header.string_array(TAG_PROVIDEVERSION).unwrap_or_default();
    let mut provides = Vec::new();
    for (index, name) in provide_names.into_iter().enumerate() {
        let flag = provide_flags.get(index).copied().unwrap_or(0);
        let version = provide_versions.get(index).cloned().unwrap_or_default();
        let text = match (flag & 0x0e, version.is_empty()) {
            (_, true) => name,
            (0x02, false) => format!("{name} < {version}"),
            (0x04, false) => format!("{name} > {version}"),
            (0x08, false) => format!("{name} = {version}"),
            (0x06, false) => format!("{name} <> {version}"),
            (0x0a, false) => format!("{name} <= {version}"),
            (0x0c, false) => format!("{name} >= {version}"),
            _ => continue,
        };
        if let Some(dependency) = parse_require(&text) {
            provides.push(dependency);
        }
    }
    provides
}

pub(super) fn parse_provide_names(header: &Header) -> Vec<String> {
    header.string_array(TAG_PROVIDENAME).unwrap_or_default()
}
