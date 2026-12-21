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

/// Builds a store plan from the files a source build placed in its store.
pub(crate) fn install(
    paths: &crate::paths::Paths,
    recipe: &Recipe,
    outcome: &BuildOutcome,
    host: &dyn HostIndex,
) -> Result<Installed> {
    let metadata = PackageMetadata {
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
    let archive_sha256 = if outcome.manifest.archive_sha256.is_empty() {
        outcome.manifest.source_sha256.clone()
    } else {
        outcome.manifest.archive_sha256.clone()
    };
    let id = layout::store_id(&metadata.name, &metadata.version, &archive_sha256);
    std::fs::create_dir_all(layout::stores(paths))?;
    let staging = tempfile::Builder::new()
        .prefix(".portalis-staging-")
        .tempdir_in(layout::stores(paths))?;
    let cas = CasStore::new(layout::cas(paths));

    let mut dependency_layers = Vec::new();
    let mut seen_layers = std::collections::BTreeSet::new();
    for dependency in &recipe.package.depends {
        let Some(layer_id) = ensure_dependency_layer_store(paths, host, dependency)? else {
            crate::util::warn(format_args!(
                "missing dependency layer store for {dependency}"
            ));
            continue;
        };
        if seen_layers.insert(layer_id.clone()) {
            dependency_layers.push(DependencyLayer { store_id: layer_id });
        }
    }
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
    layout::validate_dependency_layers(paths, Some(&id), &dependency_layers)?;
    root::assemble(&plan, &cas, &staging.path().join("root"))?;
    let entry = find_entry(&plan);
    let installed = publish_store_layers(
        paths,
        &staging,
        id,
        archive_sha256,
        plan,
        entry,
        dependency_layers,
    )?;
    if let Err(error) = super::cas::gc(paths) {
        crate::util::warn(format_args!("CAS entries were not reclaimed: {error:#}"));
    }
    Ok(installed)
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

fn ensure_dependency_layer_store(
    paths: &crate::paths::Paths,
    host: &dyn HostIndex,
    name: &str,
) -> Result<Option<String>> {
    let Some(package) = host.package(name, None)? else {
        return Ok(None);
    };
    if package.files.is_empty() {
        return Ok(None);
    }
    if let Some(id) = find_published_store(paths, name, &package.version)? {
        return Ok(Some(id));
    }
    let layer_name = format!("host-deps-{name}");
    if let Some(id) = find_published_store(paths, &layer_name, &package.version)? {
        return Ok(Some(id));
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
        return Ok(Some(existing.id));
    }
    std::fs::create_dir_all(layout::stores(paths))?;
    let staging = tempfile::Builder::new()
        .prefix(".portalis-staging-")
        .tempdir_in(layout::stores(paths))?;
    root::assemble(&plan, &cas, &staging.path().join("root"))?;
    let entry = find_entry(&plan);
    let installed = publish_store_layers(paths, &staging, id, digest, plan, entry, Vec::new())?;
    Ok(Some(installed.id))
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
