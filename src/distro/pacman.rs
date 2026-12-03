//! Arch Linux package database adapter.
//!
//! `pacman` is the only source of truth here. Version constraints use
//! `vercmp`.

use anyhow::{bail, Context, Result};
use std::path::PathBuf;
use std::process::Command;

use crate::container::depends::{Dependency, VersionConstraint, VersionOp};
use crate::container::host::{HostIndex, HostPackage};
use crate::distro::dependency::{build_dependency, split_version};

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

    fn version_matches(version: &str, constraint: &VersionConstraint) -> Result<bool> {
        let Some(path) = crate::util::trusted_program("vercmp") else {
            bail!("vercmp is not available for pacman version comparison");
        };
        let output = Command::new(path)
            .env_clear()
            .env("LC_ALL", "C")
            .args([version, constraint.version.as_str()])
            .output()
            .with_context(|| "running vercmp")?;
        if !output.status.success() {
            bail!("vercmp failed for {version} and {}", constraint.version);
        }
        let comparison: i32 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .with_context(|| "parsing vercmp output")?;
        Ok(match constraint.op {
            VersionOp::StrictlyBefore => comparison < 0,
            VersionOp::BeforeOrEqual => comparison <= 0,
            VersionOp::Exactly => comparison == 0,
            VersionOp::AfterOrEqual => comparison >= 0,
            VersionOp::StrictlyAfter => comparison > 0,
        })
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
        let directory = std::path::Path::new("/var/lib/pacman/local");
        if !directory.is_dir() {
            return Ok(None);
        }
        let mut entries = std::fs::read_dir(directory)
            .with_context(|| format!("reading {}", directory.display()))?
            .flatten()
            .collect::<Vec<_>>();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let desc = entry.path().join("desc");
            let Ok(text) = std::fs::read_to_string(&desc) else {
                continue;
            };
            let Some(name) = description_field(&text, "%NAME%") else {
                continue;
            };
            if let Some(provides) = description_field(&text, "%PROVIDES%") {
                if provides.lines().any(|provide| {
                    provide
                        .split(['=', '<', '>'])
                        .next()
                        .is_some_and(|provided| provided.trim() == wanted)
                }) {
                    return Ok(Some(name));
                }
            }
        }
        Ok(None)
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
        crate::container::depends::validate_package(name)?;
        let Some((installed_name, version)) = Self::installed_version(name)? else {
            if let Some(provider) = Self::provider(name)? {
                return self.package(&provider, None);
            }
            if let Some(path) = crate::container::host::host_libraries()?
                .into_iter()
                .find(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|file| file.starts_with(name))
                })
            {
                return Ok(Some(HostPackage {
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
            name: name.to_string(),
            version,
            depends: Self::dependencies(name)?,
            files: Self::files(name)?,
        }))
    }

    fn libraries(&self) -> Result<Vec<PathBuf>> {
        crate::container::host::host_libraries()
    }
}

fn description_field(text: &str, key: &str) -> Option<String> {
    let mut value = String::new();
    let mut in_section = false;
    for line in text.lines() {
        if in_section {
            if line.trim().is_empty() {
                break;
            }
            if !value.is_empty() {
                value.push('\n');
            }
            value.push_str(line);
            continue;
        }
        if line == key {
            in_section = true;
        }
    }
    in_section.then_some(value)
}

/// Parses the `Depends On` field from `pacman -Qi` output.
fn parse_dependencies(text: &str) -> Vec<Dependency> {
    let mut words = Vec::new();
    let mut in_depends = false;
    for line in text.lines() {
        if let Some((field, value)) = line.split_once(':') {
            if field.trim() == "Depends On" {
                in_depends = true;
                words.extend(value.split_whitespace());
            } else if in_depends {
                break;
            }
            continue;
        }
        if in_depends {
            words.extend(line.split_whitespace());
        }
    }
    words
        .into_iter()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_provides_sections() {
        let text = "%NAME%\nncurses\n\n%PROVIDES%\nlibncursesw.so=6-64\n\n";
        assert_eq!(
            description_field(text, "%NAME%").as_deref(),
            Some("ncurses")
        );
        assert_eq!(
            description_field(text, "%PROVIDES%").as_deref(),
            Some("libncursesw.so=6-64")
        );
    }

    #[test]
    fn parses_depends_with_versions() {
        let dependencies = parse_dependencies(
            "Name            : app\nDepends On      : glibc  libfoo>=2\nOptional Deps   : bar\n",
        );
        assert_eq!(dependencies.len(), 2);
        assert_eq!(dependencies[0].alternatives[0].package, "glibc");
        let constraint = dependencies[1].alternatives[0].constraint.as_ref().unwrap();
        assert_eq!(constraint.op, VersionOp::AfterOrEqual);
        assert_eq!(constraint.version, "2");
    }

    #[test]
    fn ignores_none_and_unknown_names() {
        let dependencies = parse_dependencies("Depends On      : None\n");
        assert!(dependencies.is_empty());
        assert!(parse_dependency("pkg-config>=1").is_some());
        assert!(parse_dependency("coreutils").is_some());
    }

    #[test]
    fn accepts_versioned_dependency_text() {
        let (package, operator, version) = split_version("libfoo>=1.2-3");
        assert_eq!(
            (package, operator, version),
            ("libfoo", Some(">="), Some("1.2-3"))
        );
    }
}
