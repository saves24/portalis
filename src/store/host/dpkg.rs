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
                        if crate::store::depends::base_package_name(&provided.package)
                            != virtual_name
                        {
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

    fn dependencies(package_spec: &str) -> Result<Vec<Dependency>> {
        let output = Self::query(
            "dpkg-query",
            &[
                "-W",
                "-f=${Pre-Depends}\\t${Depends}\\n",
                "--",
                package_spec,
            ],
        )?;
        if !output.status.success() {
            bail!(
                "dpkg-query -W failed for {package_spec}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        dependencies_from_output(&String::from_utf8_lossy(&output.stdout))
    }
}

mod parse;
pub(super) use parse::dependencies_from_output;
mod host;
mod versions;
pub(crate) use versions::{
    select_installed, validate_debian_version, version_compare, version_matches,
};
