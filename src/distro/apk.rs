//! Alpine Linux package database adapter.

use anyhow::{bail, Context, Result};
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use crate::distro::dependency::{build_dependency, split_version};
use crate::store::depends::{Alternative, Dependency, VersionConstraint, VersionOp};
use crate::store::host::{HostIndex, HostPackage};
use crate::store::plan::PackageMetadata;

pub(crate) struct ApkHost;

/// Alpine packages are gzip-compressed tar archives carrying `.PKGINFO`.
pub(crate) fn is_package(archive: &Path) -> bool {
    archive
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(".apk"))
}

pub(crate) fn parse_pkginfo(text: &str) -> Result<PackageMetadata> {
    let mut name = None;
    let mut version = None;
    let mut depends = Vec::new();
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
            "depend" => {
                if let Some(dependency) = parse_dependency_result(value)? {
                    depends.push(dependency);
                }
            }
            _ => {}
        }
    }
    let name = name.ok_or_else(|| anyhow::anyhow!(".PKGINFO has no pkgname"))?;
    let version = version.ok_or_else(|| anyhow::anyhow!(".PKGINFO has no pkgver"))?;
    if !crate::recipe::valid_package_name(&name) {
        bail!("invalid Alpine package name: {name:?}");
    }
    if version.is_empty()
        || version.contains('/')
        || version.contains('\\')
        || version.contains("..")
        || version
            .chars()
            .any(|character| char::is_control(character) || character.is_whitespace())
    {
        bail!("invalid Alpine package version");
    }
    Ok(PackageMetadata {
        name,
        version,
        depends,
    })
}

/// One package record from `/lib/apk/db/installed`.
#[derive(Debug, Default, PartialEq, Eq)]
struct InstalledPackage {
    name: String,
    version: String,
    depends: Vec<Dependency>,
    files: Vec<PathBuf>,
}

fn parse_installed(text: &str) -> Result<Vec<InstalledPackage>> {
    let mut packages = Vec::new();
    let mut current: Option<InstalledPackage> = None;
    let mut directory = String::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            if let Some(package) = current.take() {
                if package.name.is_empty() || package.version.is_empty() {
                    bail!("an Alpine package record has no name or version");
                }
                packages.push(package);
            }
            directory.clear();
            continue;
        }
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        let package = current.get_or_insert_with(InstalledPackage::default);
        match field {
            "P" => package.name = value.trim().to_string(),
            "V" => package.version = value.trim().to_string(),
            "D" => {
                for token in value.split_whitespace() {
                    if let Some(dependency) = parse_dependency(token) {
                        package.depends.push(dependency);
                    }
                }
            }
            "F" => {
                directory = value.trim().trim_matches('/').to_string();
            }
            "R" => {
                let path = if directory.is_empty() {
                    value.trim().to_string()
                } else {
                    format!("{}/{}", directory, value.trim())
                };
                if !path.is_empty() {
                    package.files.push(PathBuf::from(format!("/{path}")));
                }
            }
            _ => {}
        }
    }
    if let Some(package) = current {
        if package.name.is_empty() || package.version.is_empty() {
            bail!("an Alpine package record has no name or version");
        }
        packages.push(package);
    }
    Ok(packages)
}

impl ApkHost {
    pub(crate) fn new() -> Self {
        Self
    }

    fn query(arguments: &[&str]) -> Result<std::process::Output> {
        let Some(path) = crate::util::trusted_program("apk") else {
            bail!("apk is not available");
        };
        Command::new(path)
            .env_clear()
            .env("LC_ALL", "C")
            .args(arguments)
            .output()
            .with_context(|| "running apk")
    }

    fn version_matches(version: &str, constraint: &VersionConstraint) -> Result<bool> {
        let output = Self::query(&["version", "-t", version, &constraint.version])?;
        if !output.status.success() {
            bail!(
                "apk version -t failed for {version} and {}",
                constraint.version
            );
        }
        let comparison = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(match constraint.op {
            VersionOp::StrictlyBefore => comparison == "<",
            VersionOp::BeforeOrEqual => comparison == "<" || comparison == "=",
            VersionOp::Exactly => comparison == "=",
            VersionOp::AfterOrEqual => comparison == ">" || comparison == "=",
            VersionOp::StrictlyAfter => comparison == ">",
        })
    }

    fn account(&self, name: &str) -> Result<Option<InstalledPackage>> {
        let text = std::fs::read_to_string("/lib/apk/db/installed")
            .with_context(|| "reading /lib/apk/db/installed")?;
        Ok(parse_installed(&text)?
            .into_iter()
            .find(|package| package.name == name))
    }
}

impl HostIndex for ApkHost {
    fn package(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        crate::store::depends::validate_package(name)?;
        let Some(account) = self.account(name)? else {
            return Ok(None);
        };
        if let Some(constraint) = constraint {
            if !Self::version_matches(&account.version, constraint)? {
                return Ok(None);
            }
        }
        Ok(Some(HostPackage {
            root: None,
            name: account.name,
            version: account.version,
            depends: account.depends,
            files: account.files,
        }))
    }

    fn libraries(&self) -> Result<Vec<PathBuf>> {
        crate::store::host::host_libraries()
    }
}

pub(crate) fn parse_dependency(text: &str) -> Option<Dependency> {
    parse_dependency_result(text).ok().flatten()
}

pub(crate) fn parse_dependency_result(text: &str) -> Result<Option<Dependency>> {
    let text = text.trim();
    if text.is_empty()
        || text.starts_with('/')
        || text.starts_with("cmd:")
        || text.starts_with("pc:")
    {
        return Ok(None);
    }
    if text.starts_with("so:") {
        if text.len() <= 3 || text.chars().any(char::is_whitespace) {
            bail!("invalid Alpine shared-library dependency: {text}");
        }
        return Ok(Some(Dependency {
            alternatives: vec![Alternative {
                package: text.to_string(),
                constraint: None,
                architectures: Vec::new(),
                profiles: Vec::new(),
            }],
        }));
    }
    let (package, operator, version) = split_version(text);
    if let Some(operator) = operator {
        if !matches!(operator, ">=" | "<=" | "=" | ">" | "<") {
            bail!("unsupported Alpine dependency operator {operator:?} in {text}");
        }
    }
    build_dependency(package, operator, version)
        .map(Some)
        .ok_or_else(|| anyhow::anyhow!("invalid Alpine dependency: {text}"))
}

pub(crate) fn resolve_so(name: &str) -> Result<Option<String>> {
    let Some(program) = crate::util::trusted_program("apk") else {
        return Ok(None);
    };
    let output = Command::new(program)
        .env_clear()
        .env("LC_ALL", "C")
        .args(["search", name])
        .output()
        .with_context(|| format!("running apk search for {name}"))?;
    if !output.status.success() {
        bail!(
            "apk search failed for {name}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let token = line.split_whitespace().next().unwrap_or("");
        let Some((stem, release)) = token.rsplit_once("-r") else {
            continue;
        };
        if release.is_empty() || !release.chars().all(|character| character.is_ascii_digit()) {
            continue;
        }
        let Some((package, _version)) = stem.rsplit_once('-') else {
            continue;
        };
        if crate::recipe::valid_package_name(package) {
            return Ok(Some(package.to_string()));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests;
