//! Debian dpkg host package lookup.

use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};

use super::types::{HostIndex, HostPackage};
use crate::store::depends::{parse_depends, Dependency, VersionConstraint, VersionOp};

#[derive(Default)]
struct DpkgCache {
    packages: HashMap<String, Option<HostPackage>>,
    owners: HashMap<String, Option<String>>,
    versions: HashMap<String, bool>,
}

fn dpkg_cache() -> &'static Mutex<DpkgCache> {
    static CACHE: OnceLock<Mutex<DpkgCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(DpkgCache::default()))
}

fn dpkg_architecture_cache() -> &'static OnceLock<String> {
    static ARCH: OnceLock<String> = OnceLock::new();
    &ARCH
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
                            if !version_matches(provided_version, constraint)? {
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

    pub(super) fn control_field(text: &str, field: &str) -> Option<String> {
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
    let matched = match status.code() {
        Some(0) => true,
        Some(1) => false,
        _ => bail!("dpkg --compare-versions failed with {status}"),
    };
    if let Ok(mut cache) = dpkg_cache().lock() {
        cache.versions.insert(cache_key, matched);
    }
    Ok(matched)
}

pub(super) fn select_installed(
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

pub(super) fn validate_debian_version(version: &str) -> Result<()> {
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
        let cache_key = format!("{name}|{constraint:?}");
        if let Some(cached) = dpkg_cache()
            .lock()
            .map_err(|_| anyhow::anyhow!("dpkg host cache is poisoned"))?
            .packages
            .get(&cache_key)
            .cloned()
        {
            return Ok(cached);
        }
        let result: Result<Option<HostPackage>> = (|| {
            crate::store::depends::validate_package(name)?;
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
                if !version_matches(&version, constraint)? {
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
                root: None,
                name: if architecture.is_some() {
                    format!("{}:{selected_arch}", name.split(':').next().unwrap_or(name))
                } else {
                    binary_name.to_string()
                },
                version,
                depends: Self::dependencies(&control_text)?,
                files: paths,
            }))
        })();
        if let Ok(ref value) = result {
            if let Ok(mut cache) = dpkg_cache().lock() {
                cache.packages.insert(cache_key, value.clone());
            }
        }
        result
    }

    fn file_owner(&self, path: &Path) -> Result<Option<String>> {
        let text = path.to_string_lossy().to_string();
        if let Some(cached) = dpkg_cache()
            .lock()
            .map_err(|_| anyhow::anyhow!("dpkg host cache is poisoned"))?
            .owners
            .get(&text)
            .cloned()
        {
            return Ok(cached);
        }
        let result: Result<Option<String>> = (|| {
            if crate::util::trusted_program("dpkg-query").is_none() {
                return Ok(None);
            }
            let output = Self::query("dpkg-query", &["-S", "--", &text])?;
            if !output.status.success() {
                return Ok(None);
            }
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let Some((package, _)) = line.split_once(": ") else {
                    continue;
                };
                let name = package.split(':').next().unwrap_or(package).trim();
                if !name.is_empty()
                    && !name.contains(' ')
                    && crate::store::depends::validate_package(name).is_ok()
                {
                    return Ok(Some(name.to_string()));
                }
            }
            Ok(None)
        })();
        if let Ok(ref value) = result {
            if let Ok(mut cache) = dpkg_cache().lock() {
                cache.owners.insert(text, value.clone());
            }
        }
        result
    }

    fn architecture(&self) -> Result<String> {
        if let Some(cached) = dpkg_architecture_cache().get() {
            return Ok(cached.clone());
        }
        let output = Self::query("dpkg", &["--print-architecture"])?;
        if !output.status.success() {
            bail!(
                "dpkg --print-architecture failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let architecture = String::from_utf8(output.stdout)
            .context("dpkg --print-architecture returned non-UTF-8 output")?
            .trim()
            .to_string();
        let _ = dpkg_architecture_cache().set(architecture.clone());
        Ok(architecture)
    }
}
