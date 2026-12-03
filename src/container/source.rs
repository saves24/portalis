//! Assembles a container from a source build's store output.

use anyhow::{bail, Result};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::cas::CasStore;
use super::depends::{Alternative, Dependency};
use super::host::HostIndex;
use super::install::{find_entry, Installed};
use super::layout;
use super::plan::{ContainerPlan, PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin};
use super::root;
use crate::build::BuildOutcome;
use crate::recipe::Recipe;

/// Builds a container plan from the files a source build placed in its store.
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
    let archive_sha256 = outcome.manifest.source_sha256.clone();
    let id = layout::container_id(&metadata.name, &metadata.version, &archive_sha256);
    let entry_path = paths.under_path(Path::new(&format!("/usr/local/bin/{}", metadata.name)));
    let entry_exists = super::install::read_optional_entry(&entry_path)?.is_some();
    std::fs::create_dir_all(layout::containers(paths))?;
    let staging = tempfile::TempDir::new_in(layout::containers(paths))?;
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
    let missing = plan.retain_elf_closure(&roots, &recipe.files.optional)?;
    if !missing.is_empty() {
        bail!("missing shared libraries: {}", missing.join(", "));
    }
    root::assemble(&plan, &cas, &staging.path().join("root"))?;
    let entry = find_entry(&plan);
    layout::write_manifest_at(
        &staging.path().join("manifest.json"),
        &id,
        archive_sha256,
        entry.clone(),
        &plan,
    )?;
    std::fs::set_permissions(staging.path(), std::fs::Permissions::from_mode(0o755))?;
    let destination = layout::directory(paths, &id);
    super::install::ensure_container_destination_absent(&destination)?;
    std::fs::rename(staging.path(), &destination)?;
    if let Err(error) = crate::util::sync_dir(&layout::containers(paths)) {
        return Err(super::install::rollback_published_error(
            paths,
            &destination,
            error.into(),
        ));
    }
    if let Some(target) = &entry {
        let short = layout::short_id(&id);
        let qualified = layout::qualified_launcher(paths, &plan.metadata.name, short);
        if let Err(error) = super::install::write_entry_pair(
            &qualified,
            &entry_path,
            &plan.metadata.name,
            &layout::root(paths, &id),
            target,
            &super::policy::Policy::default(),
            !entry_exists,
        ) {
            return Err(super::install::rollback_published_error(
                paths,
                &destination,
                error,
            ));
        }
    }
    Ok(Installed { id, plan, entry })
}

fn add_store_entries(
    plan: &mut ContainerPlan,
    store: &Path,
    manifest: &crate::recipe::BuildManifest,
    cas: &CasStore,
) -> Result<Vec<PathBuf>> {
    for directory in &manifest.dirs {
        let target = clean_target(&directory.path)?;
        plan.insert_entry(PlanEntry {
            source: store.join(target.trim_start_matches('/')),
            target,
            mode: directory.mode,
            kind: PlanEntryKind::Directory,
            origin: PlanEntryOrigin::Package,
        })?;
    }
    let mut roots = Vec::new();
    for file in &manifest.files {
        let target = clean_target(&file.path)?;
        let source = store.join(target.trim_start_matches('/'));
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
        plan.insert_entry(PlanEntry {
            source,
            target,
            mode: file.mode,
            kind,
            origin: PlanEntryOrigin::Package,
        })?;
    }
    Ok(roots)
}

fn clean_target(target: &str) -> Result<String> {
    if !target.starts_with('/') || target.split('/').any(|part| part == "..") {
        bail!("build manifest path is not a clean absolute path: {target}");
    }
    Ok(target.to_string())
}
