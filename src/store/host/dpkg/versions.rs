//! Debian version comparison and architecture selection.

use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::store::depends::VersionConstraint;

use super::dpkg_cache;

/// Compares two Debian versions with dpkg's native semantics.
pub(crate) fn version_compare(left: &str, right: &str) -> Result<std::cmp::Ordering> {
    validate_debian_version(left)?;
    validate_debian_version(right)?;
    let Some(path) = crate::util::trusted_program("dpkg") else {
        bail!("dpkg is not available");
    };
    let compare = |operator: &str| -> Result<std::process::ExitStatus> {
        Command::new(&path)
            .env_clear()
            .env("LC_ALL", "C")
            .args(["--compare-versions", left, operator, right])
            .status()
            .with_context(|| "running dpkg --compare-versions")
    };
    if compare("=")?.code() == Some(0) {
        return Ok(std::cmp::Ordering::Equal);
    }
    let status = compare("<")?;
    match status.code() {
        Some(0) => Ok(std::cmp::Ordering::Less),
        Some(1) => Ok(std::cmp::Ordering::Greater),
        _ => bail!("dpkg --compare-versions failed with {status}"),
    }
}

pub(crate) fn version_matches(version: &str, constraint: &VersionConstraint) -> Result<bool> {
    let cache_key = format!("{version}|{:?}|{}", constraint.op, constraint.version);
    if let Some(cached) = dpkg_cache()
        .lock()
        .map_err(|_| anyhow::anyhow!("dpkg host cache is poisoned"))?
        .versions
        .get(&cache_key)
        .copied()
    {
        return Ok(cached);
    }
    validate_debian_version(version)?;
    validate_debian_version(&constraint.version)?;
    let comparison = version_compare(version, &constraint.version)?;
    let matched = crate::store::depends::constraint_matches(constraint.op, comparison);
    if let Ok(mut cache) = dpkg_cache().lock() {
        cache.versions.insert(cache_key, matched);
    }
    Ok(matched)
}

pub(crate) fn select_installed(
    output: &str,
    requested_arch: Option<&str>,
    native_architecture: &str,
) -> Option<(String, String, String)> {
    let mut installed = Vec::new();
    for line in output.lines() {
        let fields: Vec<_> = line.splitn(4, '\t').collect();
        if fields.len() != 4 || fields[2] != "install ok installed" {
            continue;
        }
        if requested_arch
            .is_some_and(|wanted| wanted != "any" && wanted != fields[1] && fields[1] != "all")
        {
            continue;
        }
        installed.push((fields[0], fields[1], fields[3]));
    }
    let selected = match requested_arch {
        Some("any") => installed
            .iter()
            .find(|(_, arch, _)| arch == &native_architecture)
            .or_else(|| installed.iter().find(|(_, arch, _)| *arch == "all"))
            .or_else(|| installed.first()),
        Some("native") => installed
            .iter()
            .find(|(_, arch, _)| arch == &native_architecture),
        Some(wanted) => installed
            .iter()
            .find(|(_, arch, _)| *arch == wanted)
            .or_else(|| installed.iter().find(|(_, arch, _)| *arch == "all")),
        None => installed
            .iter()
            .find(|(_, arch, _)| arch == &native_architecture)
            .or_else(|| installed.iter().find(|(_, arch, _)| *arch == "all")),
    };
    selected.map(|(name, arch, version)| (name.to_string(), arch.to_string(), version.to_string()))
}

pub(crate) fn validate_debian_version(version: &str) -> Result<()> {
    if version.is_empty()
        || version.starts_with('-')
        || !version.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '+' | '.' | '~' | ':' | '-')
        })
    {
        bail!("invalid Debian version: {version:?}");
    }
    Ok(())
}
