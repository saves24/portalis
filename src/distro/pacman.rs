//! Arch Linux package database adapter.
//!
//! `pacman` is the only source of truth here. Version constraints use
//! `vercmp`.

use anyhow::{bail, Context, Result};
use std::cmp::Ordering;
use std::path::PathBuf;
use std::process::Command;

use crate::distro::dependency::{build_dependency, split_version};
use crate::store::depends::{Dependency, VersionConstraint};
use crate::store::host::{HostIndex, HostPackage};

pub(crate) struct PacmanHost;

impl PacmanHost {
    pub(crate) fn new() -> Self {
        Self
    }

    fn query(arguments: &[&str]) -> Result<std::process::Output> {
        let Some(path) = crate::util::trusted_program("pacman") else {
            bail!("pacman is not available");
        };
        Command::new(path)
            .env_clear()
            .env("LC_ALL", "C")
            .args(arguments)
            .output()
            .with_context(|| "running pacman")
    }

    /// Compares two Arch versions with `vercmp`.
    pub(crate) fn version_compare(left: &str, right: &str) -> Result<Ordering> {
        let Some(path) = crate::util::trusted_program("vercmp") else {
            bail!("vercmp is not available for pacman version comparison");
        };
        let output = Command::new(path)
            .env_clear()
            .env("LC_ALL", "C")
            .args([left, right])
            .output()
            .with_context(|| "running vercmp")?;
        if !output.status.success() {
            bail!("vercmp failed for {left} and {right}");
        }
        let comparison: i32 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .with_context(|| "parsing vercmp output")?;
        Ok(match comparison.cmp(&0) {
            std::cmp::Ordering::Less => Ordering::Less,
            std::cmp::Ordering::Greater => Ordering::Greater,
            std::cmp::Ordering::Equal => Ordering::Equal,
        })
    }

    pub(crate) fn version_matches(version: &str, constraint: &VersionConstraint) -> Result<bool> {
        let comparison = Self::version_compare(version, &constraint.version)?;
        Ok(crate::store::depends::constraint_matches(constraint.op, comparison))
    }

    fn installed_version(name: &str) -> Result<Option<(String, String)>> {
        let output = Self::query(&["-Q", "--", name])?;
        if !output.status.success() {
            if output.status.code() == Some(1) {
                return Ok(None);
            }
            bail!(
                "pacman -Q failed for {name}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let line = String::from_utf8_lossy(&output.stdout);
        let line = line
            .lines()
            .find(|line| !line.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("pacman -Q returned no package for {name}"))?;
        let (package, version) = line
            .split_once(' ')
            .ok_or_else(|| anyhow::anyhow!("invalid pacman -Q line: {line:?}"))?;
        Ok(Some((
            package.trim().to_string(),
            version.trim().to_string(),
        )))
    }

    /// Finds the installed package that provides a capability name.
    fn provider(requested: &str) -> Result<Option<String>> {
        let wanted = requested
            .split(['=', '<', '>'])
            .next()
            .unwrap_or(requested)
            .trim();
        let output = Self::query(&["-Qi"])?;
        if !output.status.success() {
            return Ok(None);
        }
        Ok(provider_from_info(
            &String::from_utf8_lossy(&output.stdout),
            wanted,
        ))
    }

    fn files(name: &str) -> Result<Vec<PathBuf>> {
        let output = Self::query(&["-Ql", "--", name])?;
        if !output.status.success() {
            bail!(
                "pacman -Ql failed for {name}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let mut paths = Vec::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let Some((_, path)) = line.split_once(' ') else {
                continue;
            };
            if path.starts_with('/') {
                paths.push(PathBuf::from(path));
            }
        }
        Ok(paths)
    }

    fn dependencies(name: &str) -> Result<Vec<Dependency>> {
        let output = Self::query(&["-Qi", "--", name])?;
        if !output.status.success() {
            bail!(
                "pacman -Qi failed for {name}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(parse_dependencies(&String::from_utf8_lossy(&output.stdout)))
    }
}

impl HostIndex for PacmanHost {
    fn package(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        crate::store::depends::validate_package(name)?;
        let Some((installed_name, version)) = Self::installed_version(name)? else {
            if let Some(provider) = Self::provider(name)? {
                return self.package(&provider, None);
            }
            if let Some(path) = crate::store::host::host_libraries()?
                .into_iter()
                .find(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|file| file.starts_with(name))
                })
            {
                return Ok(Some(HostPackage {
                    root: None,
                    name: name.to_string(),
                    version: String::new(),
                    depends: Vec::new(),
                    files: vec![path],
                }));
            }
            return Ok(None);
        };
        // A capability name such as `libreadline.so=8-64` carries its own
        // provided version; the installed package version is unrelated.
        let constraint = if installed_name == name {
            constraint
        } else {
            None
        };
        if let Some(constraint) = constraint {
            if !Self::version_matches(&version, constraint)? {
                return Ok(None);
            }
        }
        Ok(Some(HostPackage {
            root: None,
            name: name.to_string(),
            version,
            depends: Self::dependencies(name)?,
            files: Self::files(name)?,
        }))
    }

    fn libraries(&self) -> Result<Vec<PathBuf>> {
        crate::store::host::host_libraries()
    }
}

fn provider_from_info(text: &str, wanted: &str) -> Option<String> {
    for block in text.split("\n\n") {
        let Some(name) = info_field(block, "Name") else {
            continue;
        };
        let Some(provides) = info_field(block, "Provides") else {
            continue;
        };
        if provides.split_whitespace().any(|provide| {
            provide
                .split(['=', '<', '>'])
                .next()
                .is_some_and(|provided| provided.trim() == wanted)
        }) {
            return Some(name);
        }
    }
    None
}

/// Returns one `key : value` field, joining continuation lines with spaces.
fn info_field(text: &str, key: &str) -> Option<String> {
    let mut value = String::new();
    let mut found = false;
    for line in text.lines() {
        if found {
            if line.trim().is_empty() || !(line.starts_with(' ') || line.starts_with('\t')) {
                break;
            }
            if !value.is_empty() {
                value.push(' ');
            }
            value.push_str(line.trim());
            continue;
        }
        let Some((field, rest)) = line.split_once(':') else {
            continue;
        };
        if field.trim() == key {
            found = true;
            value.push_str(rest.trim());
        }
    }
    found.then_some(value)
}

/// Parses the `Depends On` field from `pacman -Qi` output.
fn parse_dependencies(text: &str) -> Vec<Dependency> {
    let Some(value) = info_field(text, "Depends On") else {
        return Vec::new();
    };
    value
        .split_whitespace()
        .filter(|word| *word != "None")
        .filter_map(parse_dependency)
        .collect()
}

pub(crate) fn parse_dependency(text: &str) -> Option<Dependency> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let (package, operator, version) = split_version(text);
    build_dependency(package, operator, version)
}

