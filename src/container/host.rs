//! Host package lookup used by container planning.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::depends::{parse_depends, Dependency, VersionConstraint, VersionOp};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HostPackage {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) depends: Vec<Dependency>,
    #[serde(skip)]
    pub(crate) files: Vec<PathBuf>,
}

pub(crate) trait HostIndex {
    fn package(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>>;

    fn architecture(&self) -> Result<String> {
        Ok(match std::env::consts::ARCH {
            "x86_64" => "amd64".to_string(),
            "aarch64" => "arm64".to_string(),
            "x86" => "i386".to_string(),
            architecture => architecture.to_string(),
        })
    }

    fn build_profiles(&self) -> Result<std::collections::BTreeSet<String>> {
        Ok(std::env::var("DEB_BUILD_PROFILES")
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_string)
            .collect())
    }

    /// True when `package` can resolve package names through a native database.
    fn uses_packages(&self) -> bool {
        true
    }

    /// Host library files used when the native package database is unavailable.
    fn libraries(&self) -> Result<Vec<PathBuf>> {
        Ok(Vec::new())
    }
}

pub(crate) struct DpkgHost;

impl DpkgHost {
    pub(crate) fn new() -> Self {
        Self
    }

    fn virtual_provider(
        &self,
        requested: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<String>> {
        let (virtual_name, requested_arch) = requested
            .split_once(':')
            .map_or((requested, None), |(name, arch)| (name, Some(arch)));
        let native_architecture = self.architecture()?;
        let wanted_architecture = match requested_arch {
            Some("native") => Some(native_architecture.as_str()),
            Some("any") | None => None,
            Some(architecture) => Some(architecture),
        };
        let output = Self::query(
            "dpkg-query",
            &[
                "-W",
                "-f=${binary:Package}\\t${Architecture}\\t${Status}\\t${Version}\\t${Provides}\\n",
            ],
        )?;
        if !output.status.success() {
            bail!(
                "dpkg-query could not enumerate installed package Provides: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let mut providers = Vec::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let fields: Vec<_> = line.splitn(5, '\t').collect();
            if fields.len() != 5 || fields[2] != "install ok installed" {
                continue;
            }
            if wanted_architecture.is_some_and(|arch| arch != fields[1] && fields[1] != "all") {
                continue;
            }
            if !fields[4].is_empty() {
                for dependency in parse_depends(fields[4])
                    .with_context(|| format!("parsing Provides for {}", fields[0]))?
                {
                    for provided in dependency.alternatives {
                        if provided.package.split(':').next() != Some(virtual_name) {
                            continue;
                        }
                        let provided_version = provided.constraint.and_then(|constraint| {
                            (constraint.op == VersionOp::Exactly).then_some(constraint.version)
                        });
                        if let Some(constraint) = constraint {
                            let Some(provided_version) = provided_version.as_deref() else {
                                continue;
                            };
                            if !Self::version_matches(provided_version, constraint)? {
                                continue;
                            }
                        }
                        providers.push((fields[0].to_string(), fields[1].to_string()));
                    }
                }
            }
        }
        Ok(providers
            .iter()
            .find(|(_, architecture)| architecture == &native_architecture)
            .or_else(|| {
                providers
                    .iter()
                    .find(|(_, architecture)| architecture == "all")
            })
            .or_else(|| {
                if requested_arch == Some("any") {
                    providers.first()
                } else {
                    None
                }
            })
            .map(|(package, _)| package.clone()))
    }

    fn query(program: &str, arguments: &[&str]) -> Result<std::process::Output> {
        let Some(path) = crate::util::trusted_program(program) else {
            bail!("{program} is not available");
        };
        Command::new(path)
            .env_clear()
            .env("LC_ALL", "C")
            .args(arguments)
            .output()
            .with_context(|| format!("running {program}"))
    }

    fn version_matches(version: &str, constraint: &VersionConstraint) -> Result<bool> {
        validate_debian_version(version)?;
        validate_debian_version(&constraint.version)?;
        let Some(path) = crate::util::trusted_program("dpkg") else {
            bail!("dpkg is not available");
        };
        let op = match constraint.op {
            VersionOp::StrictlyBefore => "<<",
            VersionOp::BeforeOrEqual => "<=",
            VersionOp::Exactly => "=",
            VersionOp::AfterOrEqual => ">=",
            VersionOp::StrictlyAfter => ">>",
        };
        let status = Command::new(path)
            .env_clear()
            .env("LC_ALL", "C")
            .args([
                "--compare-versions",
                version,
                op,
                constraint.version.as_str(),
            ])
            .status()
            .with_context(|| "running dpkg --compare-versions")?;
        match status.code() {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => bail!("dpkg --compare-versions failed with {status}"),
        }
    }

    fn control_field(text: &str, field: &str) -> Option<String> {
        let mut value = String::new();
        let mut found = false;
        for line in text.lines() {
            if line.starts_with(' ') || line.starts_with('\t') {
                if found {
                    value.push(' ');
                    value.push_str(line.trim());
                }
                continue;
            }
            if found {
                break;
            }
            if let Some((name, rest)) = line.split_once(':') {
                if name == field {
                    found = true;
                    value.push_str(rest.trim());
                }
            }
        }
        found.then_some(value)
    }

    fn dependencies(text: &str) -> Result<Vec<Dependency>> {
        let mut depends = Vec::new();
        for field in ["Pre-Depends", "Depends"] {
            if let Some(value) = Self::control_field(text, field) {
                depends.extend(parse_depends(&value).with_context(|| format!("parsing {field}"))?);
            }
        }
        Ok(depends)
    }
}

fn select_installed(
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

fn validate_debian_version(version: &str) -> Result<()> {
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

impl HostIndex for DpkgHost {
    fn package(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        super::depends::validate_package(name)?;
        let architecture = name.split_once(':').map(|(_, arch)| arch);
        let query_name = match architecture {
            Some("native") | Some("any") => name.split(':').next().unwrap_or(name),
            _ => name,
        };
        let status = Self::query(
            "dpkg-query",
            &[
                "-W",
                "-f=${binary:Package}\\t${Architecture}\\t${Status}\\t${Version}\\n",
                "--",
                query_name,
            ],
        )?;
        if !status.status.success() {
            let stderr = String::from_utf8_lossy(&status.stderr);
            if status.status.code() == Some(1) && stderr.contains("no packages found") {
                return match self.virtual_provider(name, constraint)? {
                    Some(package) => self.package(&package, None),
                    None => Ok(None),
                };
            }
            bail!("dpkg-query -W failed for {name}: {}", stderr.trim());
        }
        let native_architecture = self.architecture()?;
        let selected_architecture = match architecture {
            Some("native") => Some(native_architecture.as_str()),
            other => other,
        };
        let Some((binary_name, selected_arch, version)) = select_installed(
            &String::from_utf8_lossy(&status.stdout),
            selected_architecture,
            &native_architecture,
        ) else {
            return match self.virtual_provider(name, constraint)? {
                Some(package) => self.package(&package, None),
                None => Ok(None),
            };
        };
        validate_debian_version(&version)?;
        if let Some(constraint) = constraint {
            if !Self::version_matches(&version, constraint)? {
                return Ok(None);
            }
        }
        let package_spec = binary_name.clone();
        let control = Self::query("dpkg-query", &["-s", "--", &package_spec])?;
        if !control.status.success() {
            bail!(
                "dpkg-query -s failed for {package_spec}: {}",
                String::from_utf8_lossy(&control.stderr).trim()
            );
        }
        let control_text = String::from_utf8_lossy(&control.stdout);
        let files = Self::query("dpkg-query", &["-L", "--", &package_spec])?;
        if !files.status.success() {
            bail!(
                "dpkg-query -L failed for {package_spec}: {}",
                String::from_utf8_lossy(&files.stderr).trim()
            );
        }
        let mut paths = Vec::new();
        for line in String::from_utf8_lossy(&files.stdout).lines() {
            if line.starts_with('/') {
                paths.push(PathBuf::from(line));
            }
        }
        Ok(Some(HostPackage {
            name: if architecture.is_some() {
                format!("{}:{selected_arch}", name.split(':').next().unwrap_or(name))
            } else {
                binary_name.to_string()
            },
            version,
            depends: Self::dependencies(&control_text)?,
            files: paths,
        }))
    }

    fn architecture(&self) -> Result<String> {
        let output = Self::query("dpkg", &["--print-architecture"])?;
        if !output.status.success() {
            bail!(
                "dpkg --print-architecture failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        String::from_utf8(output.stdout)
            .context("dpkg --print-architecture returned non-UTF-8 output")
            .map(|architecture| architecture.trim().to_string())
    }
}

pub(crate) struct HostLibraryIndex;

/// Host libraries discovered through `ldconfig` and the common library
/// directories.
pub(crate) fn host_libraries() -> Result<Vec<PathBuf>> {
    let mut paths = std::collections::BTreeSet::new();
    for path in crate::elf::ldconfig_libraries().into_values() {
        if let Some(path) = canonical_library_path(Path::new(&path)) {
            paths.insert(path);
        }
    }
    for directory in ["/lib", "/usr/lib", "/lib64", "/usr/lib64", "/usr/local/lib"] {
        let Ok(entries) = std::fs::read_dir(directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !entry.file_name().to_string_lossy().contains(".so") {
                continue;
            }
            if let Some(path) = canonical_library_path(&path) {
                paths.insert(path);
            }
        }
    }
    Ok(paths.into_iter().collect())
}

/// Resolves a symlinked directory such as `/lib -> /usr/lib` without
/// resolving the library symlink itself.
fn canonical_library_path(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    let parent = path.parent()?.canonicalize().ok()?;
    let path = parent.join(name);
    if path.is_file() || std::fs::symlink_metadata(&path).is_ok() {
        Some(path)
    } else {
        None
    }
}

impl HostIndex for HostLibraryIndex {
    fn package(
        &self,
        _name: &str,
        _constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        Ok(None)
    }

    fn uses_packages(&self) -> bool {
        false
    }

    fn libraries(&self) -> Result<Vec<PathBuf>> {
        host_libraries()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiarch_query_output_selects_requested_or_native_architecture() {
        let output = concat!(
            "libfoo:i386\ti386\tinstall ok installed\t1.2-1\n",
            "libfoo:amd64\tamd64\tinstall ok installed\t1.3-1\n",
            "unconfigured\tamd64\tunpack ok unpacked\t2\n",
        );
        assert_eq!(
            select_installed(output, None, "amd64"),
            Some(("libfoo:amd64".into(), "amd64".into(), "1.3-1".into()))
        );
        assert_eq!(
            select_installed(output, Some("i386"), "amd64"),
            Some(("libfoo:i386".into(), "i386".into(), "1.2-1".into()))
        );
        assert_eq!(select_installed(output, Some("arm64"), "amd64"), None);
    }

    #[test]
    fn parses_tab_indented_control_field_continuations() {
        assert_eq!(
            DpkgHost::control_field("Depends: foo,\n\tbar\nDescription: demo\n", "Depends")
                .as_deref(),
            Some("foo, bar")
        );
    }

    #[test]
    fn rejects_option_like_debian_versions() {
        assert!(validate_debian_version("--help").is_err());
        assert!(validate_debian_version("1.2-3").is_ok());
    }
}
