//! StoreDebHost query implementation.

use super::*;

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
            batch: Vec::new(),
        }
    }

    /// Registers the (name, version) pairs of archives that are being
    /// installed in the same batch so they can satisfy each other's
    /// dependencies before any of them is installed.
    pub(crate) fn with_batch(mut self, batch: Vec<(String, String)>) -> Self {
        self.batch = batch;
        self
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
                        .any(|alternative| {
                            crate::store::depends::base_package_name(&alternative.package)
                                == requirement
                        })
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

    fn lookup_name(&self, name: &str) -> Result<Option<String>> {
        if name.starts_with('/') || name.contains('(') {
            let prefetched = self.providers.borrow().get(name).cloned();
            if let Some(provider) = prefetched {
                return Ok(Some(provider));
            }
            if let Some(provider) = self.cached_provider(name) {
                return Ok(Some(provider));
            }
            let provider = crate::distro::rpm::resolve_provider(name)?;
            if let Some(provider) = provider.as_ref() {
                self.providers
                    .borrow_mut()
                    .insert(name.to_string(), provider.clone());
            }
            return Ok(provider);
        }
        Ok(None)
    }

    fn resolve_installed(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        if name.starts_with("user(") || name.starts_with("group(") {
            return Ok(None);
        }
        let lookup = self.lookup_name(name)?;
        let lookup = lookup.as_deref().unwrap_or(name);
        if let Some(package) = self.base.package(lookup, constraint)? {
            return Ok(Some(package));
        }
        if let Some(package) = self.store_package(lookup, constraint)? {
            return Ok(Some(package));
        }
        // Archives installed in the same batch can satisfy each other even
        // though neither is installed yet (e.g. libruby3.2 <-> ruby-sdbm).
        let bare = lookup
            .strip_suffix(":any")
            .or_else(|| lookup.strip_suffix(":native"))
            .unwrap_or(lookup);
        for (name, version) in &self.batch {
            if name != bare {
                continue;
            }
            if let Some(constraint) = constraint {
                if !crate::store::depends::version_satisfies(
                    crate::store::PackageFormat::Deb,
                    version,
                    constraint,
                )? {
                    continue;
                }
            }
            return Ok(Some(HostPackage {
                name: name.clone(),
                version: version.clone(),
                depends: Vec::new(),
                files: Vec::new(),
                root: None,
            }));
        }
        Ok(None)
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
        if let Some(path) = cached_archive(&cache, name, constraint)?.map(|item| item.path.clone())
        {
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
            let Some(format) = crate::store::PackageFormat::detect(&path) else {
                continue;
            };
            let provides = match format {
                crate::store::PackageFormat::Deb => crate::store::deb::provides(&path)?,
                crate::store::PackageFormat::Arch => crate::store::arch::provides(&path)?,
                crate::store::PackageFormat::Rpm => crate::store::rpm::provides(&path)?,
            };
            cache.closure.insert(metadata.name.clone());
            fresh.push(metadata.name.clone());
            cache.archives.push(DownloadedArchive {
                name: metadata.name,
                version: metadata.version,
                provides,
                path,
                format,
            });
        }
        let closure: Vec<String> = cache.closure.iter().cloned().collect();
        let candidate = cached_archive(&cache, name, constraint)?.map(|item| item.path.clone());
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
        helpers::installed_store_package(self.paths, name, constraint)
    }
}

impl HostIndex for StoreDebHost<'_> {
    fn downloaded_archive_file(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Option<PathBuf> {
        let cache = self.downloads.borrow();
        cached_archive(&cache, name, constraint)
            .ok()
            .flatten()
            .map(|item| item.path.clone())
    }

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
        // downloads; never silently drop them here.
        if let Some(package) = self.resolve_installed(name, constraint)? {
            return Ok(Some(package));
        }
        let lookup = self.lookup_name(name)?;
        let lookup = lookup.as_deref().unwrap_or(name);
        self.download_package(lookup, constraint)
    }

    fn package_without_download(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        self.resolve_installed(name, constraint)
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
