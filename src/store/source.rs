//! Assembles a store from a source build's store output.

use anyhow::{bail, Context, Result};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::cas::CasStore;
use super::depends::{Alternative, Dependency};
use super::host::HostIndex;
use super::install::{find_entry, publish_store_layers, Installed};
use super::layout::{self, DependencyLayer};
use super::plan::{PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};
use super::root;
use crate::build::BuildOutcome;
use crate::recipe::Recipe;

#[allow(clippy::large_enum_variant)]
enum PreparedLayer {
    Existing(String),
    Staged {
        id: String,
        digest: String,
        plan: StorePlan,
        staging: tempfile::TempDir,
    },
}

/// Builds a store plan from the files a source build placed in its store.
pub(crate) fn install(
    paths: &crate::paths::Paths,
    recipe: &Recipe,
    outcome: &BuildOutcome,
    host: &dyn HostIndex,
) -> Result<Installed> {
    let mut metadata = PackageMetadata {
        name: recipe.package.name.clone(),
        version: recipe.package.version.clone(),
        depends: recipe
            .package
            .depends
            .iter()
            .map(|package| Dependency {
                alternatives: vec![Alternative {
                    package: package.clone(),
                    constraint: None,
                    architectures: Vec::new(),
                    profiles: Vec::new(),
                }],
            })
            .collect(),
    };
    for package in automatic_host_dependencies(outcome, host, &metadata.name) {
        if metadata.depends.iter().any(|dependency| {
            dependency
                .alternatives
                .iter()
                .any(|alternative| alternative.package == package)
        }) {
            continue;
        }
        metadata.depends.push(Dependency {
            alternatives: vec![Alternative {
                package,
                constraint: None,
                architectures: Vec::new(),
                profiles: Vec::new(),
            }],
        });
    }
    let archive_sha256 = if outcome.manifest.archive_sha256.is_empty() {
        outcome.manifest.source_sha256.clone()
    } else {
        outcome.manifest.archive_sha256.clone()
    };
    let id = layout::store_id(&metadata.name, &metadata.version, &archive_sha256);
    let cas = CasStore::new(layout::cas(paths));
    let mut plan = super::plan::build_plan(&metadata, host, &cas)?;
    if !plan.is_complete() {
        let missing = plan
            .missing
            .iter()
            .map(|item| format!("{} (required by {})", item.package, item.required_by))
            .collect::<Vec<_>>()
            .join(", ");
        bail!("missing host dependencies: {missing}");
    }
    let roots = add_store_entries(&mut plan, &outcome.store_path, &outcome.manifest, &cas)?;
    let missing = plan.retain_elf_closure(&roots)?;
    if !missing.is_empty() {
        bail!("missing shared libraries: {}", missing.join(", "));
    }
    prune_dependency_entries(&mut plan, &recipe.package.name);
    plan.unify_commands()?;
    plan.normalize_privileges()?;
    super::plan::add_usrmerge_host_links(&mut plan)?;

    std::fs::create_dir_all(layout::stores(paths))?;
    let staging = tempfile::Builder::new()
        .prefix(".portalis-staging-")
        .tempdir_in(layout::stores(paths))?;
    root::assemble_scope(&plan, &cas, &staging.path().join("root"), paths.is_user())?;

    let mut prepared_layers = Vec::new();
    let mut seen_layers = std::collections::BTreeSet::new();
    for dependency in &metadata.depends {
        for alternative in &dependency.alternatives {
            let dependency = alternative.package.as_str();
            let Some(layer) = prepare_dependency_layer_store(paths, host, dependency)? else {
                crate::util::warn(format_args!(
                    "missing dependency layer store for {dependency}"
                ));
                continue;
            };
            let layer_id = match &layer {
                PreparedLayer::Existing(id) => id.clone(),
                PreparedLayer::Staged { id, .. } => id.clone(),
            };
            if seen_layers.insert(layer_id) {
                prepared_layers.push(layer);
            }
        }
    }

    let mut dependency_layers = Vec::new();
    let mut published_new_layers: Vec<(String, String, String)> = Vec::new();
    let publish_result = (|| -> Result<Installed> {
        for layer in prepared_layers {
            match layer {
                PreparedLayer::Existing(id) => {
                    dependency_layers.push(DependencyLayer { store_id: id });
                }
                PreparedLayer::Staged {
                    id,
                    digest,
                    plan,
                    staging,
                } => {
                    let layer_name = plan.metadata.name.clone();
                    let layer_version = plan.metadata.version.clone();
                    let entry = find_entry(&plan);
                    let installed =
                        publish_store_layers(paths, &staging, id, digest, plan, entry, Vec::new())?;
                    published_new_layers.push((layer_name, layer_version, installed.id.clone()));
                    dependency_layers.push(DependencyLayer {
                        store_id: installed.id,
                    });
                }
            }
        }
        layout::validate_dependency_layers(paths, Some(&id), &dependency_layers)?;
        let entry = find_entry(&plan);
        publish_store_layers(
            paths,
            &staging,
            id,
            archive_sha256,
            plan,
            entry,
            dependency_layers,
        )
    })();
    let installed = match publish_result {
        Ok(installed) => installed,
        Err(error) => {
            for (name, version, store_id) in published_new_layers.into_iter().rev() {
                let directory = layout::directory_name(&name, &version, &store_id);
                let destination = layout::active_store_path(paths, &name, &directory);
                if let Err(cleanup_error) = std::fs::remove_dir_all(&destination) {
                    crate::util::warn(format_args!(
                        "failed to roll back newly published dependency layer {} {}: {cleanup_error:#}",
                        name, version
                    ));
                } else if let Some(parent) = destination.parent() {
                    let _ = std::fs::remove_dir(parent);
                }
            }
            return Err(error);
        }
    };
    if let Err(error) = super::cas::gc(paths) {
        crate::util::warn(format_args!("CAS entries were not reclaimed: {error:#}"));
    }
    Ok(installed)
}

fn automatic_host_dependencies(
    outcome: &BuildOutcome,
    host: &dyn HostIndex,
    package_name: &str,
) -> Vec<String> {
    let archive_names: std::collections::BTreeSet<String> = outcome
        .manifest
        .files
        .iter()
        .filter_map(|file| {
            Path::new(&file.path)
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
        })
        .collect();
    let candidates = crate::elf::ldconfig_library_candidates();
    let mut names = std::collections::BTreeSet::new();
    for file in &outcome.manifest.files {
        let path = outcome.store_path.join(file.path.trim_start_matches('/'));
        let Some(info) = crate::elf::elf_info(&path) else {
            continue;
        };
        let bits = info.bits;
        let machine = info.machine;
        let mut libraries = info.needed;
        if let Some(interpreter) = info.interpreter {
            libraries.push(interpreter);
        }
        for needed in libraries {
            if crate::elf::is_vdso(&needed) {
                continue;
            }
            let Some(base) = Path::new(&needed)
                .file_name()
                .and_then(|name| name.to_str())
            else {
                continue;
            };
            if archive_names.contains(base) {
                continue;
            }
            let library_path = if Path::new(&needed).is_absolute() {
                PathBuf::from(&needed)
            } else {
                let Some(path) =
                    crate::elf::find_ldconfig_library(&candidates, &needed, base, bits, machine)
                else {
                    continue;
                };
                path
            };
            let library_path = library_path.canonicalize().unwrap_or(library_path);
            let Ok(Some(owner)) = host.file_owner(&library_path) else {
                continue;
            };
            if owner != package_name && crate::store::depends::validate_package(&owner).is_ok() {
                names.insert(owner);
            }
        }
    }
    names.into_iter().collect()
}

fn find_published_store(
    paths: &crate::paths::Paths,
    name: &str,
    version: &str,
) -> Result<Option<String>> {
    let entries = layout::list_entries(paths)?;
    let mut matches: Vec<_> = entries
        .into_iter()
        .filter(|entry| {
            entry.manifest.plan.metadata.name == name
                && entry.manifest.plan.metadata.version == version
        })
        .collect();
    if let Some(active) = matches.iter().find(|entry| !entry.archived) {
        return Ok(Some(active.id.clone()));
    }
    matches.sort_by_key(|entry| entry.id.clone());
    Ok(matches.pop().map(|entry| entry.id))
}

fn prepare_dependency_layer_store(
    paths: &crate::paths::Paths,
    host: &dyn HostIndex,
    name: &str,
) -> Result<Option<PreparedLayer>> {
    let Some(package) = host.package(name, None)? else {
        return Ok(None);
    };
    if package.files.is_empty() {
        return Ok(None);
    }
    if let Some(id) = find_published_store(paths, name, &package.version)? {
        return Ok(Some(PreparedLayer::Existing(id)));
    }
    let layer_name = format!("host-deps-{name}");
    if let Some(id) = find_published_store(paths, &layer_name, &package.version)? {
        return Ok(Some(PreparedLayer::Existing(id)));
    }
    let metadata = PackageMetadata {
        name: layer_name.clone(),
        version: package.version.clone(),
        depends: vec![Dependency {
            alternatives: vec![Alternative {
                package: name.to_string(),
                constraint: None,
                architectures: Vec::new(),
                profiles: Vec::new(),
            }],
        }],
    };
    let cas = CasStore::new(layout::cas(paths));
    let mut plan = super::plan::build_plan(&metadata, host, &cas)?;
    if !plan.is_complete() {
        let missing = plan
            .missing
            .iter()
            .map(|item| format!("{} (required by {})", item.package, item.required_by))
            .collect::<Vec<_>>()
            .join(", ");
        bail!("missing host dependencies for layer {name}: {missing}");
    }
    plan.unify_commands()?;
    plan.normalize_privileges()?;
    super::plan::add_usrmerge_host_links(&mut plan)?;
    let digest = crate::util::sha256_bytes(&serde_json::to_vec(&plan.entries)?);
    let id = layout::store_id(&metadata.name, &metadata.version, &digest);
    if let Some(existing) = layout::list_entries(paths)?
        .into_iter()
        .find(|entry| entry.id == id)
    {
        return Ok(Some(PreparedLayer::Existing(existing.id)));
    }
    std::fs::create_dir_all(layout::stores(paths))?;
    let staging = tempfile::Builder::new()
        .prefix(".portalis-staging-")
        .tempdir_in(layout::stores(paths))?;
    root::assemble_scope(&plan, &cas, &staging.path().join("root"), paths.is_user())?;
    Ok(Some(PreparedLayer::Staged {
        id,
        digest,
        plan,
        staging,
    }))
}

fn prune_dependency_entries(plan: &mut StorePlan, app: &str) {
    plan.entries
        .retain(|entry| entry.package.is_none() || entry.package.as_deref() == Some(app));
    let targets: std::collections::BTreeSet<&str> = plan
        .entries
        .iter()
        .map(|entry| entry.target.as_str())
        .collect();
    plan.owners
        .retain(|target, _| targets.contains(target.as_str()));
    plan.hardlinks.retain(|alias, representative| {
        targets.contains(alias.as_str()) && targets.contains(representative.as_str())
    });
}

fn same_entry_content(left: &PlanEntry, right: &PlanEntry) -> bool {
    left.kind == right.kind && left.mode == right.mode
}

fn insert_app_entry(plan: &mut StorePlan, entry: PlanEntry) -> Result<()> {
    let target = entry.target.clone();
    if let Some(existing) = plan.entry(&target).cloned() {
        if existing.package.as_deref() == entry.package.as_deref() {
            return plan.insert_entry(entry);
        }
        if !same_entry_content(&existing, &entry) {
            bail!(
                "application file {} conflicts with dependency layer target {}",
                target,
                target
            );
        }
        plan.entries.retain(|item| item.target != target);
    }
    plan.insert_entry(entry)
}

fn add_store_entries(
    plan: &mut StorePlan,
    store: &Path,
    manifest: &crate::recipe::BuildManifest,
    cas: &CasStore,
) -> Result<Vec<PathBuf>> {
    let mut inode_groups: std::collections::BTreeMap<(u64, u64), Vec<String>> =
        std::collections::BTreeMap::new();
    for directory in &manifest.dirs {
        let target = clean_target(&directory.path)?;
        let source = store.join(target.trim_start_matches('/'));
        if let Ok(metadata) = std::fs::symlink_metadata(&source) {
            plan.owners.insert(
                target.clone(),
                (metadata.uid(), metadata.gid(), metadata.mtime() as u32),
            );
        }
        insert_app_entry(
            plan,
            PlanEntry {
                source,
                target,
                host_path: None,
                package: Some(plan.metadata.name.clone()),
                original_mode: None,
                original_capability: None,
                identity: None,
                mode: directory.mode,
                kind: PlanEntryKind::Directory,
                origin: PlanEntryOrigin::Package,
            },
        )?;
    }
    let mut roots = Vec::new();
    for file in &manifest.files {
        let target = clean_target(&file.path)?;
        let source = store.join(target.trim_start_matches('/'));
        let metadata = std::fs::symlink_metadata(&source)
            .with_context(|| format!("reading {}", source.display()))?;
        let identity = if metadata.file_type().is_file() {
            Some((metadata.dev(), metadata.ino()))
        } else if metadata.file_type().is_symlink() {
            std::fs::metadata(&source)
                .ok()
                .map(|target| (target.dev(), target.ino()))
        } else {
            None
        };
        plan.owners.insert(
            target.clone(),
            (metadata.uid(), metadata.gid(), metadata.mtime() as u32),
        );
        if metadata.file_type().is_file() {
            inode_groups
                .entry((metadata.dev(), metadata.ino()))
                .or_default()
                .push(target.clone());
        }
        let kind = if let Some(link) = &file.link {
            PlanEntryKind::Symlink {
                target: link.clone(),
            }
        } else {
            let sha256 = cas.add_file(&source)?;
            if crate::elf::is_elf(&source) {
                roots.push(PathBuf::from(&target));
            }
            PlanEntryKind::File { sha256 }
        };
        insert_app_entry(
            plan,
            PlanEntry {
                source,
                target,
                host_path: None,
                package: Some(plan.metadata.name.clone()),
                original_mode: None,
                original_capability: None,
                identity,
                mode: file.mode,
                kind,
                origin: PlanEntryOrigin::Package,
            },
        )?;
    }
    for group in inode_groups.values() {
        if let Some(representative) = group.iter().min().cloned() {
            for alias in group {
                if alias != &representative {
                    plan.hardlinks.insert(alias.clone(), representative.clone());
                }
            }
        }
    }
    Ok(roots)
}

fn clean_target(target: &str) -> Result<String> {
    if !target.starts_with('/') || target.split('/').any(|part| part == "..") {
        bail!("build manifest path is not a clean absolute path: {target}");
    }
    Ok(target.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::Paths;
    use crate::recipe::{BuildManifest, ManifestFile, Recipe};
    use crate::store::host::HostPackage;
    use crate::store::layout as store_layout;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    struct LayerHost {
        root: PathBuf,
        files: Vec<PathBuf>,
    }

    impl HostIndex for LayerHost {
        fn package(
            &self,
            name: &str,
            _constraint: Option<&crate::store::depends::VersionConstraint>,
        ) -> Result<Option<HostPackage>> {
            if name != "libprovider" {
                return Ok(None);
            }
            Ok(Some(HostPackage {
                name: name.to_string(),
                version: "1".to_string(),
                depends: Vec::new(),
                files: self.files.clone(),
                root: Some(self.root.clone()),
            }))
        }

        fn uses_packages(&self) -> bool {
            true
        }
    }

    #[test]
    fn failed_main_install_rolls_back_newly_published_host_dependency_layers() {
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        paths.ensure_layout().unwrap();
        let main_store = work.path().join("main-store");
        fs::create_dir_all(main_store.join("usr/bin")).unwrap();
        let app = main_store.join("usr/bin/app");
        fs::copy(crate::elf::dynamic_elf_for_tests(), &app).unwrap();
        fs::set_permissions(&app, fs::Permissions::from_mode(0o755)).unwrap();
        let manifest = BuildManifest {
            name: "app".to_string(),
            version: "1.0".to_string(),
            recipe_sha256: String::new(),
            source_sha256: String::new(),
            archive_sha256: "a".repeat(64),
            rpath: Vec::new(),
            confinement: "none".to_string(),
            files: vec![ManifestFile {
                path: "/usr/bin/app".to_string(),
                sha256: crate::util::sha256_file(&app).unwrap(),
                mode: 0o755,
                link: None,
            }],
            dirs: Vec::new(),
        };
        let outcome = BuildOutcome {
            store_path: main_store,
            manifest,
            log_path: work.path().join("build.log"),
        };
        let host_root = work.path().join("host-root");
        fs::create_dir_all(host_root.join("usr/lib")).unwrap();
        fs::create_dir_all(host_root.join("lib")).unwrap();
        let provider = host_root.join("usr/lib/libprovider.so");
        fs::write(&provider, b"provider").unwrap();
        // Satisfy the dynamic ELF closure so the plan stage succeeds and the
        // failure is forced later, during the main store publish.
        let mut files = vec![provider];
        let info = crate::elf::elf_info(&app).expect("app ELF");
        for needed in &info.needed {
            if crate::elf::is_vdso(needed) {
                continue;
            }
            let base = Path::new(needed)
                .file_name()
                .expect("library basename")
                .to_string_lossy()
                .to_string();
            let source = if Path::new(needed).is_absolute() {
                PathBuf::from(needed)
            } else {
                crate::elf::find_ldconfig_library(
                    &crate::elf::ldconfig_library_candidates(),
                    needed,
                    &base,
                    info.bits,
                    info.machine,
                )
                .unwrap_or_else(|| panic!("host library {needed} not found"))
            };
            let destination = host_root.join("usr/lib").join(&base);
            fs::copy(source, &destination).unwrap();
            files.push(destination);
        }
        if let Some(interpreter) = &info.interpreter {
            let base = Path::new(interpreter)
                .file_name()
                .expect("interpreter basename")
                .to_string_lossy()
                .to_string();
            let destination = host_root.join("lib").join(&base);
            fs::copy(interpreter, &destination).unwrap();
            files.push(destination);
        }
        let host = LayerHost {
            root: host_root,
            files,
        };
        let recipe = Recipe::parse(
            "package.name = app\npackage.version = 1.0\npackage.depends = libprovider\nsource.kind = binary\nsource.file = app.tar.gz\nsource.sha256 = 0000000000000000000000000000000000000000000000000000000000000000\nbuild.system = custom\ninstall.prefix = /\n",
        )
        .unwrap();
        // Occupy the main store destination so publishing the dependency layer
        // succeeds but the main store publish fails.
        let main_id = store_layout::store_id("app", "1.0", &"a".repeat(64));
        let main_directory = store_layout::directory_name("app", "1.0", &main_id);
        let main_destination = store_layout::active_store_path(&paths, "app", &main_directory);
        fs::create_dir_all(main_destination.parent().unwrap()).unwrap();
        fs::write(&main_destination, b"occupied").unwrap();

        let error = match install(&paths, &recipe, &outcome, &host) {
            Ok(_) => panic!("main install should fail on occupied store destination"),
            Err(error) => error,
        };
        assert!(
            format!("{error:#}").contains("store already exists"),
            "unexpected failure point: {error:#}"
        );
        assert!(main_destination.is_file());
        assert!(
            !store_layout::stores(&paths)
                .join("host-deps-libprovider")
                .exists(),
            "newly published host dependency layer was not rolled back"
        );
        assert!(store_layout::list_entries(&paths).unwrap().is_empty());
    }
}
