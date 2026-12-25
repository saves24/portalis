//! Assembles a store from a source build's store output.

use anyhow::{bail, Context, Result};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::cas::CasStore;
use super::depends::{Alternative, Dependency};
use super::host::HostIndex;
use super::install::{find_entry, publish_store, Installed};
use super::layout;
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
    _lock: &crate::util::WriteLock,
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
    let cas = CasStore::new(layout::cas(paths));
    let mut plan = super::plan::build_plan(&metadata, host, &cas)?;
    if !plan.missing.is_empty() {
        let missing = plan
            .missing
            .iter()
            .map(|item| format!("{} (required by {})", item.package, item.required_by))
            .collect::<Vec<_>>()
            .join(", ");
        crate::util::warn(format_args!(
            "missing host dependencies: {missing}; the package may fail to start"
        ));
    }
    let roots = add_store_entries(&mut plan, &outcome.store_path, &outcome.manifest)?;
    let missing = plan.retain_elf_closure(&roots)?;
    if !missing.is_empty() {
        bail!("missing shared libraries: {}", missing.join(", "));
    }
    plan.unify_commands()?;
    plan.normalize_privileges()?;
    super::plan::add_usrmerge_host_links(&mut plan)?;
    let fingerprint = crate::store::plan::plan_fingerprint(&plan);
    let id = layout::fingerprinted_store_id(
        &metadata.name,
        &metadata.version,
        &archive_sha256,
        &fingerprint,
    );

    std::fs::create_dir_all(layout::stores(paths))?;
    let staging = tempfile::Builder::new()
        .prefix(".portalis-staging-")
        .tempdir_in(layout::stores(paths))?;
    root::assemble_scope(
        &plan,
        &cas,
        &staging.path().join("root"),
        paths.is_user(),
        false,
    )?;

    let entry = find_entry(&plan);
    let installed = publish_store(paths, &staging, id, archive_sha256, plan, entry, _lock)?;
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
            let sha256 = crate::store::cas::hash_verified_source(&source)?;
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
