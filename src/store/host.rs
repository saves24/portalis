//! Host package lookup used by store planning.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::depends::{parse_depends, Alternative, Dependency, VersionConstraint, VersionOp};
use super::layout;
use crate::paths::Paths;
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HostPackage {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) depends: Vec<Dependency>,
    #[serde(skip)]
    pub(crate) files: Vec<PathBuf>,
    #[serde(skip)]
    pub(crate) root: Option<PathBuf>,
}

pub(crate) trait HostIndex {
    fn package(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>>;

    fn prefetch(&self, _requirements: &[String]) {}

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

    /// Finds the host package that owns a file, when the host can answer it.
    fn file_owner(&self, _path: &Path) -> Result<Option<String>> {
        Ok(None)
    }
}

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

fn version_satisfies(path: &Path, version: &str, constraint: &VersionConstraint) -> bool {
    if crate::store::deb::is_deb(path) {
        return version_matches(version, constraint).unwrap_or(false);
    }
    let Some(ordering) = crate::resolve::compare_versions(version, &constraint.version) else {
        return false;
    };
    match constraint.op {
        VersionOp::StrictlyBefore => ordering == std::cmp::Ordering::Less,
        VersionOp::BeforeOrEqual => ordering != std::cmp::Ordering::Greater,
        VersionOp::Exactly => ordering == std::cmp::Ordering::Equal,
        VersionOp::AfterOrEqual => ordering != std::cmp::Ordering::Less,
        VersionOp::StrictlyAfter => ordering == std::cmp::Ordering::Greater,
    }
}

fn cached_archive<'a>(
    cache: &'a DownloadCache,
    name: &str,
    constraint: Option<&VersionConstraint>,
) -> Option<&'a DownloadedArchive> {
    cache.archives.iter().find(|item| {
        if item.name == name {
            return constraint
                .is_none_or(|constraint| version_satisfies(&item.path, &item.version, constraint));
        }
        item.provides.iter().any(|dependency| {
            dependency.alternatives.iter().any(|alternative| {
                if alternative.package.split(':').next() != Some(name) {
                    return false;
                }
                let Some(requested) = constraint else {
                    return true;
                };
                let Some(provided) = alternative.constraint.as_ref() else {
                    return false;
                };
                provided.op == VersionOp::Exactly
                    && version_satisfies(&item.path, &provided.version, requested)
            })
        })
    })
}

fn looks_like_package(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    name.ends_with(".deb")
        || name.ends_with(".rpm")
        || name.ends_with(".apk")
        || name.ends_with(".pkg.tar")
        || name.ends_with(".pkg.tar.zst")
        || name.ends_with(".pkg.tar.xz")
        || name.ends_with(".pkg.tar.gz")
        || name.ends_with(".pkg.tar.bz2")
}

pub(crate) struct StoreDebHost<'a> {
    paths: &'a Paths,
    base: Box<dyn HostIndex>,
    downloads: RefCell<DownloadCache>,
    providers: RefCell<std::collections::BTreeMap<String, String>>,
}

#[derive(Default)]
struct DownloadCache {
    directory: Option<tempfile::TempDir>,
    archives: Vec<DownloadedArchive>,
    extracted: Vec<tempfile::TempDir>,
    closure: std::collections::BTreeSet<String>,
}

struct DownloadedArchive {
    name: String,
    version: String,
    provides: Vec<Dependency>,
    path: PathBuf,
}

impl<'a> StoreDebHost<'a> {
    pub(crate) fn new(paths: &'a Paths) -> Self {
        let base: Box<dyn HostIndex> = if crate::util::trusted_program("dpkg-query").is_some()
            && Path::new("/var/lib/dpkg/status").is_file()
        {
            Box::new(DpkgHost::new())
        } else {
            Box::new(HostLibraryIndex)
        };
        Self::with_base(paths, base)
    }

    pub(crate) fn with_base(paths: &'a Paths, base: Box<dyn HostIndex>) -> Self {
        Self {
            paths,
            base,
            downloads: RefCell::new(DownloadCache::default()),
            providers: RefCell::new(std::collections::BTreeMap::new()),
        }
    }

    fn cached_provider(&self, requirement: &str) -> Option<String> {
        let cache = self.downloads.borrow();
        cache
            .archives
            .iter()
            .find(|archive| {
                archive.provides.iter().any(|dependency| {
                    dependency
                        .alternatives
                        .iter()
                        .any(|alternative| alternative.package == requirement)
                })
            })
            .map(|archive| archive.name.clone())
    }

    fn prefetch_providers(&self, requirements: &[String]) {
        let mut pending = Vec::new();
        for requirement in requirements {
            if self.providers.borrow().contains_key(requirement)
                || self.cached_provider(requirement).is_some()
            {
                continue;
            }
            pending.push(requirement.clone());
        }
        if pending.is_empty() {
            return;
        }
        if let Ok(providers) = crate::distro::rpm::resolve_providers(&pending) {
            self.providers.borrow_mut().extend(providers);
        }
    }

    fn download_package(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        let directory = {
            let mut cache = self.downloads.borrow_mut();
            if cache.directory.is_none() {
                let parent = self.paths.state_dir();
                std::fs::create_dir_all(&parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
                cache.directory = Some(tempfile::TempDir::new_in(&parent).with_context(|| {
                    format!("creating a download directory in {}", parent.display())
                })?);
            }
            cache
                .directory
                .as_ref()
                .expect("directory")
                .path()
                .to_path_buf()
        };
        let cache = self.downloads.borrow();
        if let Some(path) = cached_archive(&cache, name, constraint).map(|item| item.path.clone()) {
            drop(cache);
            return self.extract_downloaded(&path);
        }
        drop(cache);
        let downloaded = crate::distro::acquire::download(name, constraint, &directory)?;
        let mut cache = self.downloads.borrow_mut();
        let mut fresh = Vec::new();
        for path in downloaded {
            if !looks_like_package(&path) {
                continue;
            }
            if cache.archives.iter().any(|item| item.path == path) {
                continue;
            }
            let metadata = match crate::store::install::archive_metadata(&path) {
                Ok(metadata) => metadata,
                Err(_) => continue,
            };
            let provides = if crate::store::deb::is_deb(&path) {
                crate::store::deb::provides(&path)?
            } else if crate::store::arch::is_arch(&path) {
                crate::store::arch::provides(&path)?
            } else if crate::store::rpm::is_rpm(&path) {
                crate::store::rpm::provides(&path)?
            } else if crate::store::apk::is_apk(&path) {
                crate::store::apk::provides(&path)?
            } else {
                Vec::new()
            };
            cache.closure.insert(metadata.name.clone());
            fresh.push(metadata.name.clone());
            cache.archives.push(DownloadedArchive {
                name: metadata.name,
                version: metadata.version,
                provides,
                path,
            });
        }
        let closure: Vec<String> = cache.closure.iter().cloned().collect();
        let candidate = cached_archive(&cache, name, constraint).map(|item| item.path.clone());
        drop(cache);
        let Some(path) = candidate else {
            bail!("host package manager did not download a package matching dependency {name}");
        };
        let mut package = self.extract_downloaded(&path)?;
        if !fresh.is_empty() {
            if let Some(package) = package.as_mut() {
                for other in closure {
                    if other != package.name {
                        package.depends.push(Dependency {
                            alternatives: vec![Alternative {
                                package: other,
                                constraint: None,
                                architectures: Vec::new(),
                                profiles: Vec::new(),
                            }],
                        });
                    }
                }
            }
        }
        Ok(package)
    }

    fn extract_downloaded(&self, archive: &Path) -> Result<Option<HostPackage>> {
        let directory = {
            let cache = self.downloads.borrow();
            cache
                .directory
                .as_ref()
                .expect("download directory")
                .path()
                .to_path_buf()
        };
        let root = tempfile::TempDir::new_in(&directory).with_context(|| {
            format!(
                "creating an extraction directory in {}",
                directory.display()
            )
        })?;
        let metadata = if crate::store::deb::is_deb(archive) {
            crate::store::deb::extract_payload(archive, root.path())?
        } else if crate::store::arch::is_arch(archive) {
            crate::store::arch::extract_payload(archive, root.path())?
        } else if crate::store::rpm::is_rpm(archive) {
            crate::store::rpm::extract_package(archive, root.path())?
        } else if crate::store::apk::is_apk(archive) {
            crate::store::apk::extract_payload(archive, root.path())?
        } else {
            bail!(
                "unsupported dependency archive format: {}",
                archive.display()
            );
        };
        let root_path = root.path().to_path_buf();
        let mut files = Vec::new();
        for entry in walkdir::WalkDir::new(&root_path)
            .follow_links(false)
            .into_iter()
        {
            let entry = entry.with_context(|| format!("walking {}", root_path.display()))?;
            if entry.depth() == 0 {
                continue;
            }
            files.push(entry.into_path());
        }
        files.sort();
        let mut depends = metadata.depends;
        if self.downloads.borrow().closure.contains(&metadata.name) {
            depends.retain(|dependency| {
                dependency.alternatives.iter().all(|alternative| {
                    !alternative.package.starts_with('/') && !alternative.package.contains('(')
                })
            });
        }
        self.downloads.borrow_mut().extracted.push(root);
        Ok(Some(HostPackage {
            name: metadata.name,
            version: metadata.version,
            depends,
            files,
            root: Some(root_path),
        }))
    }

    fn store_package(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        let requested = name.split(':').next().unwrap_or(name);
        let entries = layout::list_entries(self.paths)?;
        let active = layout::active_id(self.paths, requested).ok().flatten();
        let chosen = entries
            .iter()
            .find(|entry| {
                !entry.archived
                    && entry.manifest.plan.metadata.name == requested
                    && active.as_deref() == Some(entry.id.as_str())
            })
            .or_else(|| {
                entries
                    .iter()
                    .find(|entry| !entry.archived && entry.manifest.plan.metadata.name == requested)
            });
        let Some(entry) = chosen else {
            return Ok(None);
        };
        if let Some(constraint) = constraint {
            if !version_matches(&entry.manifest.plan.metadata.version, constraint)? {
                return Ok(None);
            }
        }
        let root = entry.path.clone();
        let mut files = Vec::new();
        for item in &entry.manifest.plan.entries {
            if !item.target.starts_with('/') || item.target == "/" {
                continue;
            }
            files.push(root.join(item.target.trim_start_matches('/')));
        }
        Ok(Some(HostPackage {
            name: entry.manifest.plan.metadata.name.clone(),
            version: entry.manifest.plan.metadata.version.clone(),
            depends: entry.manifest.plan.metadata.depends.clone(),
            files,
            root: Some(root),
        }))
    }
}

impl HostIndex for StoreDebHost<'_> {
    fn prefetch(&self, requirements: &[String]) {
        let special: Vec<String> = requirements
            .iter()
            .filter(|name| name.starts_with('/') || name.contains('('))
            .cloned()
            .collect();
        self.prefetch_providers(&special);
    }

    fn package(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        if name.starts_with("user(") || name.starts_with("group(") {
            return Ok(None);
        }
        if !self.base.uses_packages() {
            return Ok(None);
        }
        let resolved = if name.starts_with("so:") {
            crate::distro::apk::resolve_so(name)?
        } else if name.starts_with('/') || name.contains('(') {
            let prefetched = self.providers.borrow().get(name).cloned();
            if let Some(provider) = prefetched {
                Some(provider)
            } else if let Some(provider) = self.cached_provider(name) {
                Some(provider)
            } else {
                let provider = crate::distro::rpm::resolve_provider(name)?;
                if let Some(provider) = provider.as_ref() {
                    self.providers
                        .borrow_mut()
                        .insert(name.to_string(), provider.clone());
                }
                provider
            }
        } else {
            None
        };
        let lookup = resolved.as_deref().unwrap_or(name);
        if let Some(package) = self.base.package(lookup, constraint)? {
            return Ok(Some(package));
        }
        if let Some(package) = self.store_package(lookup, constraint)? {
            return Ok(Some(package));
        }
        self.download_package(lookup, constraint)
    }

    fn architecture(&self) -> Result<String> {
        self.base.architecture()
    }

    fn build_profiles(&self) -> Result<std::collections::BTreeSet<String>> {
        self.base.build_profiles()
    }

    fn uses_packages(&self) -> bool {
        self.base.uses_packages()
    }

    fn file_owner(&self, path: &Path) -> Result<Option<String>> {
        self.base.file_owner(path)
    }

    fn libraries(&self) -> Result<Vec<PathBuf>> {
        self.base.libraries()
    }
}

pub(crate) struct HostLibraryIndex;

/// Host libraries discovered through `ldconfig` and the common library
/// directories.
pub(crate) fn host_libraries() -> Result<Vec<PathBuf>> {
    let mut paths = std::collections::BTreeSet::new();
    for candidate_paths in crate::elf::ldconfig_library_candidates().into_values() {
        for path in candidate_paths {
            if let Some(path) = canonical_library_path(Path::new(&path)) {
                paths.insert(path);
            }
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
mod tests;
