//! Store and download-backed Debian host package lookup.

use anyhow::{bail, Context, Result};
use std::cell::RefCell;
use std::path::{Path, PathBuf};

use super::dpkg::{version_matches, DpkgHost};
use super::types::{HostIndex, HostPackage};
use super::HostLibraryIndex;
use crate::paths::Paths;
use crate::store::depends::{Alternative, Dependency, VersionConstraint, VersionOp};
use crate::store::layout;

fn version_satisfies(path: &Path, version: &str, constraint: &VersionConstraint) -> bool {
    if crate::store::PackageFormat::detect(path) == Some(crate::store::PackageFormat::Deb) {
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

pub(super) fn cached_archive<'a>(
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

fn missing_package_error(error: &anyhow::Error) -> bool {
    let message = format!("{error:#}").to_ascii_lowercase();
    [
        "unable to locate package",
        "has no installation candidate",
        "no match for argument",
        "no packages marked for download",
        "target not found",
        "unable to select packages",
        "no such package",
    ]
    .iter()
    .any(|needle| message.contains(needle))
}

pub(crate) struct StoreDebHost<'a> {
    paths: &'a Paths,
    base: Box<dyn HostIndex>,
    downloads: RefCell<DownloadCache>,
    providers: RefCell<std::collections::BTreeMap<String, String>>,
}

#[derive(Default)]
pub(super) struct DownloadCache {
    pub(super) directory: Option<tempfile::TempDir>,
    pub(super) archives: Vec<DownloadedArchive>,
    pub(super) extracted: Vec<tempfile::TempDir>,
    pub(super) closure: std::collections::BTreeSet<String>,
}

pub(super) struct DownloadedArchive {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) provides: Vec<Dependency>,
    pub(super) path: PathBuf,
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
        let downloaded = match crate::distro::acquire::download(name, constraint, &directory) {
            Ok(downloaded) => downloaded,
            Err(error) if missing_package_error(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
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
            let provides = match crate::store::PackageFormat::detect(&path) {
                Some(crate::store::PackageFormat::Deb) => crate::store::deb::provides(&path)?,
                Some(crate::store::PackageFormat::Arch) => crate::store::arch::provides(&path)?,
                Some(crate::store::PackageFormat::Rpm) => crate::store::rpm::provides(&path)?,
                Some(crate::store::PackageFormat::Apk) => crate::store::apk::provides(&path)?,
                None => Vec::new(),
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
        let metadata = match crate::store::PackageFormat::detect(archive) {
            Some(crate::store::PackageFormat::Deb) => {
                crate::store::deb::extract_payload(archive, root.path())?
            }
            Some(crate::store::PackageFormat::Arch) => {
                crate::store::arch::extract_payload(archive, root.path())?
            }
            Some(crate::store::PackageFormat::Rpm) => {
                crate::store::rpm::extract_package(archive, root.path())?
            }
            Some(crate::store::PackageFormat::Apk) => {
                crate::store::apk::extract_payload(archive, root.path())?
            }
            None => {
                bail!(
                    "unsupported dependency archive format: {}",
                    archive.display()
                );
            }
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
                entry.manifest.plan.metadata.name == requested
                    && active.as_deref() == Some(entry.id.as_str())
            })
            .or_else(|| {
                entries
                    .iter()
                    .find(|entry| entry.manifest.plan.metadata.name == requested)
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
            // Keeps only entries owned by this store package.
            if item
                .package
                .as_deref()
                .is_some_and(|package| package != entry.manifest.plan.metadata.name)
            {
                continue;
            }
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
        // Always resolve via packages: even on hosts without native dpkg,
        // .deb dependencies are resolvable through the installed store and
        // downloads, so never silently drop them here.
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
        // StoreDebHost can resolve package names via the installed store and
        // downloads regardless of whether the base host has native dpkg.
        true
    }

    fn file_owner(&self, path: &Path) -> Result<Option<String>> {
        self.base.file_owner(path)
    }

    fn libraries(&self) -> Result<Vec<PathBuf>> {
        self.base.libraries()
    }
}
