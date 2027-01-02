//! RpmHost package database queries.

use anyhow::{bail, Context, Result};
use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::dependency::parse_requires;
use super::package::RpmHost;
use crate::store::depends::{Dependency, VersionConstraint};
use crate::store::host::{HostIndex, HostPackage};

impl RpmHost {
    pub(crate) fn new() -> Self {
        Self
    }

    fn query(arguments: &[&str]) -> Result<std::process::Output> {
        let Some(path) = crate::util::trusted_program("rpm") else {
            bail!("rpm is not available");
        };
        Command::new(path)
            .env_clear()
            .env("LC_ALL", "C")
            .args(arguments)
            .output()
            .with_context(|| "running rpm")
    }

    fn provider(name: &str) -> Result<Option<String>> {
        let output = Self::query(&["-q", "--qf", "%{NAME}\\n", "--whatprovides", "--", name])?;
        if !output.status.success() {
            return Ok(None);
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(text
            .lines()
            .find(|line| !line.trim().is_empty())
            .map(|line| line.trim().to_string()))
    }

    fn installed(name: &str) -> Result<Option<(String, String)>> {
        let output = Self::query(&[
            "-q",
            "--qf",
            "%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n",
            "--",
            name,
        ])?;
        if !output.status.success() {
            if output.status.code() == Some(1) {
                return Ok(None);
            }
            bail!(
                "rpm -q failed for {name}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let line = text
            .lines()
            .find(|line| !line.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("rpm -q returned no package for {name}"))?;
        let (package, version) = line
            .split_once('\t')
            .ok_or_else(|| anyhow::anyhow!("invalid rpm -q line: {line:?}"))?;
        let version = version.trim();
        let version = version.strip_prefix("0:").unwrap_or(version).to_string();
        Ok(Some((package.trim().to_string(), version)))
    }

    /// Compares two RPM versions with rpm's native `rpm.vercmp` primitive.
    pub(crate) fn version_compare(left: &str, right: &str) -> Result<Ordering> {
        // rpm's Lua interpreter has the same comparison primitive the
        // dependency solver uses; rpm --whatprovides accepts package names but
        // not the `name >= version` form used in Requires lines.
        if left.is_empty()
            || right.is_empty()
            || left.chars().any(|character| {
                !character.is_ascii_alphanumeric()
                    && !matches!(character, '.' | '_' | '+' | '~' | '^' | ':' | '-')
            })
            || right.chars().any(|character| {
                !character.is_ascii_alphanumeric()
                    && !matches!(character, '.' | '_' | '+' | '~' | '^' | ':' | '-')
            })
        {
            bail!("invalid RPM version constraint");
        }
        let expression = format!("%{{lua: print(rpm.vercmp(\"{left}\", \"{right}\"))}}");
        let output = Self::query(&["--eval", &expression])?;
        if !output.status.success() {
            bail!(
                "rpm version comparison failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let comparison: i32 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .with_context(|| "parsing rpm version comparison")?;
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

    fn files(name: &str) -> Result<Vec<PathBuf>> {
        let output = Self::query(&["-ql", "--", name])?;
        if !output.status.success() {
            bail!(
                "rpm -ql failed for {name}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let mut paths = Vec::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if !line.starts_with('/') {
                continue;
            }
            let Ok(metadata) = std::fs::symlink_metadata(line) else {
                continue;
            };
            // Directories are recreated by root assembly; including them can
            // collide when two packages disagree about a shared directory.
            if !metadata.is_dir() {
                paths.push(PathBuf::from(line));
            }
        }
        Ok(paths)
    }

    fn dependencies(name: &str) -> Result<Vec<Dependency>> {
        let output = Self::query(&["-qR", "--", name])?;
        if !output.status.success() {
            bail!(
                "rpm -qR failed for {name}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(parse_requires(&String::from_utf8_lossy(&output.stdout)))
    }
}

impl HostIndex for RpmHost {
    fn package(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        crate::store::depends::validate_package(name)?;
        let Some((package, version)) = Self::installed(name)? else {
            if let Some(provider) = Self::provider(name)? {
                return self.package(&provider, None);
            }
            return Ok(None);
        };
        if let Some(constraint) = constraint {
            if !Self::version_matches(&version, constraint)? {
                return Ok(None);
            }
        }
        Ok(Some(HostPackage {
            root: None,
            name: package.clone(),
            version,
            depends: Self::dependencies(&package)?,
            files: Self::files(&package)?,
        }))
    }

    fn libraries(&self) -> Result<Vec<PathBuf>> {
        crate::store::host::host_libraries()
    }

    fn file_owner(&self, path: &Path) -> Result<Option<String>> {
        let Ok(output) = Self::query(&["-qf", "--qf", "%{NAME}\\n", "--", &path.to_string_lossy()])
        else {
            return Ok(None);
        };
        if !output.status.success() {
            return Ok(None);
        }
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .find(|line| !line.trim().is_empty())
            .map(|line| line.trim().to_string()))
    }
}
