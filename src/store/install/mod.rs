//! Persists a built store under the state directory.

use anyhow::{bail, Context, Result};
use std::path::Path;

use super::host::HostIndex;
use super::layout;
use super::payload;
use super::plan::{self, PackageMetadata, StorePlan};
use super::root;
use crate::paths::Paths;
use crate::progress;
use crate::util::WriteLock;

mod entries;
mod publish;
mod state;

pub(crate) use entries::find_entry;

pub(crate) use publish::{
    ensure_store_not_in_use, publish_store, reconcile_pending_profile, recover_publish,
};

pub(crate) struct Installed {
    pub(crate) id: String,
    pub(crate) plan: StorePlan,
    pub(crate) entry: Option<String>,
    pub(crate) reinstalled: bool,
}

pub(crate) fn archive_metadata(archive: &Path) -> Result<PackageMetadata> {
    match super::PackageFormat::detect(archive) {
        Some(super::PackageFormat::Deb) => crate::store::deb::read_metadata(archive),
        Some(super::PackageFormat::Arch) => crate::store::arch::read_metadata(archive),
        Some(super::PackageFormat::Rpm) => crate::store::rpm::read_metadata(archive),
        None => bail!("not a recognized store archive: {}", archive.display()),
    }
}

/// Inspects the lifecycle hooks of a store archive without installing it.
pub(crate) fn archive_lifecycle(
    archive: &Path,
    metadata: &PackageMetadata,
) -> Result<crate::store::lifecycle::PackageLifecycle> {
    match super::PackageFormat::detect(archive) {
        Some(super::PackageFormat::Deb) => {
            crate::store::lifecycle::inspect_debian(archive, &metadata.name, &metadata.version)
        }
        Some(super::PackageFormat::Rpm) => crate::store::rpm::read_lifecycle(archive),
        Some(super::PackageFormat::Arch) => crate::store::arch::read_lifecycle(archive, metadata),
        None => bail!("not a recognized store archive: {}", archive.display()),
    }
}

/// Reuses an already-published store when the same name/version/archive is
/// installed again and the store passes integrity checks. Returns `None` when
/// no matching store exists or the store needs rebuilding.
pub(crate) fn reuse_same_version_store(
    paths: &Paths,
    name: &str,
    version: &str,
    archive_sha256: &str,
    _lock: &WriteLock,
) -> Result<Option<Installed>> {
    let entries = layout::named_entries(paths, name)?;
    let Some(entry) = entries.into_iter().find(|entry| {
        entry.manifest.plan.metadata.name == name
            && entry.manifest.plan.metadata.version == version
            && entry.manifest.archive_sha256 == archive_sha256
    }) else {
        return Ok(None);
    };
    if !crate::store::layout::store_manifest_problems(paths).is_empty() {
        return Ok(None);
    }
    if !crate::store::verify::store_problems(&entry)?.is_empty() {
        return Ok(None);
    }
    ensure_store_not_in_use(paths, &entry)?;
    crate::profile::sync_after_store_change_with(
        paths,
        &[(name.to_string(), entry.id.clone())],
        _lock,
    )?;
    Ok(Some(Installed {
        id: entry.id.clone(),
        plan: entry.manifest.plan.clone(),
        entry: entry.manifest.entry.clone(),
        reinstalled: true,
    }))
}

/// Fails early when a native-format package depends on host packages that are
/// not installed. Only applies when the archive format matches the host's
/// native package database; cross-format installs keep their existing
/// behavior. Performs no writes and downloads nothing.
pub(crate) fn preflight_native_dependencies(
    metadata: &PackageMetadata,
    format: super::PackageFormat,
    host: &dyn super::host::HostIndex,
) -> Result<()> {
    if crate::distro::native_package_format() != Some(format) {
        return Ok(());
    }
    let resolution = crate::store::plan::resolve(metadata, &NoDownloadHost(host))?;
    let missing = &resolution.missing;
    if !missing.is_empty() {
        bail!(
            "missing host dependencies for {} {}: {}; install them with the host package manager first",
            metadata.name,
            metadata.version,
            missing
                .iter()
                .map(|m| m.package.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    Ok(())
}

/// Wraps a host index so dependency resolution never downloads anything;
/// every lookup goes straight to `package_without_download`.
pub(crate) struct NoDownloadHost<'a>(pub(crate) &'a dyn HostIndex);

impl HostIndex for NoDownloadHost<'_> {
    fn package(
        &self,
        name: &str,
        constraint: Option<&crate::store::depends::VersionConstraint>,
    ) -> Result<Option<super::host::HostPackage>> {
        self.0.package_without_download(name, constraint)
    }

    fn package_without_download(
        &self,
        name: &str,
        constraint: Option<&crate::store::depends::VersionConstraint>,
    ) -> Result<Option<super::host::HostPackage>> {
        self.0.package_without_download(name, constraint)
    }

    fn prefetch(&self, requirements: &[String]) {
        self.0.prefetch(requirements);
    }

    fn architecture(&self) -> Result<String> {
        self.0.architecture()
    }

    fn build_profiles(&self) -> Result<std::collections::BTreeSet<String>> {
        self.0.build_profiles()
    }

    fn uses_packages(&self) -> bool {
        self.0.uses_packages()
    }

    fn keeps_host_entries(&self) -> bool {
        self.0.keeps_host_entries()
    }

    fn libraries(&self) -> Result<Vec<std::path::PathBuf>> {
        self.0.libraries()
    }

    fn file_owner(&self, path: &Path) -> Result<Option<String>> {
        self.0.file_owner(path)
    }
}

pub(super) fn build_plan_base(
    metadata: &PackageMetadata,
    host: &dyn HostIndex,
) -> Result<StorePlan> {
    let plan = plan::build_plan(metadata, host)?;
    if !plan.missing.is_empty() {
        let missing = plan
            .missing
            .iter()
            .map(|item| format!("{} (required by {})", item.package, item.required_by))
            .collect::<Vec<_>>()
            .join(", ");
        bail!("missing host dependencies: {missing}; install them with the host package manager first");
    }
    Ok(plan)
}

#[derive(Clone, Copy)]
pub(super) struct FinalizeOptions {
    pub(crate) keep_host_entries: bool,
}

pub(super) fn finalize_plan(
    mut plan: StorePlan,
    paths: &Paths,
    roots: &[std::path::PathBuf],
    add_links: impl FnOnce(&mut StorePlan) -> Result<()>,
    root_path: &Path,
    user_scope: bool,
    options: FinalizeOptions,
) -> Result<StorePlan> {
    let mut missing = plan.retain_elf_closure_with_host(roots, options.keep_host_entries)?;
    while !missing.is_empty() {
        if !add_store_provided_libraries(&mut plan, paths, &missing)? {
            break;
        }
        let next = plan.retain_elf_closure_with_host(roots, options.keep_host_entries)?;
        if next == missing {
            break;
        }
        missing = next;
    }
    if !missing.is_empty() {
        let added = add_host_library_entries(&mut plan, &missing)?;
        if !added.is_empty() {
            missing = plan.retain_elf_closure_with_host(roots, options.keep_host_entries)?;
            if missing.is_empty() {
                // Host library entries only served to satisfy the ELF closure;
                // drop them so they do not land in the manifest.
                plan.entries
                    .retain(|entry| !added.iter().any(|target| target == &entry.target));
            }
        }
    }
    if !missing.is_empty() {
        bail!(
            "missing shared libraries: {}; install the provider packages with the host package manager first",
            missing.join(", ")
        );
    }
    plan.unify_commands()?;
    plan.normalize_privileges()?;
    add_links(&mut plan)?;
    plan::add_usrmerge_host_links(&mut plan)?;
    root::assemble_scope(&plan, root_path, user_scope)?;
    Ok(plan)
}

fn add_host_library_entries(plan: &mut StorePlan, missing: &[String]) -> Result<Vec<String>> {
    let libraries = crate::store::host::host_libraries()?;
    let mut added = Vec::new();
    for name in missing {
        let Some(path) = libraries
            .iter()
            .find(|path| path.file_name().and_then(|file| file.to_str()) == Some(name.as_str()))
        else {
            continue;
        };
        if crate::store::plan::append_host_library_file(plan, path)? {
            // The appended entry's target is the canonicalized host path.
            if let Some(entry) = plan
                .entries
                .iter()
                .rev()
                .find(|entry| entry.source == *path)
            {
                added.push(entry.target.clone());
            }
        }
    }
    Ok(added)
}

fn add_store_provided_libraries(
    plan: &mut StorePlan,
    paths: &Paths,
    missing: &[String],
) -> Result<bool> {
    let entries = crate::store::layout::list_entries(paths)?;
    let mut added = false;
    for name in missing {
        let entry = entries.iter().find(|store| {
            let provides = crate::store::depends::package_provides(
                &store.manifest.plan.metadata.provides,
                name,
            );
            if provides {
                return true;
            }
            // The package may ship the missing library as a plain file without
            // declaring it in `provides` (e.g. libglu1-mesa ships libGLU.so.1).
            store.manifest.plan.entries.iter().any(|item| {
                item.package.as_deref() == Some(store.manifest.plan.metadata.name.as_str())
                    && Path::new(&item.target)
                        .file_name()
                        .is_some_and(|file| file == std::ffi::OsStr::new(name.as_str()))
            })
        });
        let Some(entry) = entry else {
            continue;
        };
        let package = crate::store::host::installed_store_package(
            paths,
            &entry.manifest.plan.metadata.name,
            None,
        )?;
        let Some(package) = package else {
            continue;
        };
        crate::store::plan::append_package_entries(plan, &package)?;
        added = true;
    }
    Ok(added)
}

fn strip_store_write_bits(plan: &mut StorePlan) {
    for entry in &mut plan.entries {
        if !matches!(
            entry.kind,
            crate::store::plan::PlanEntryKind::Symlink { .. }
        ) {
            entry.mode &= !0o222;
        }
    }
}

/// Creates the stores directory and a private staging area.
pub(super) fn staging_setup(paths: &Paths) -> Result<tempfile::TempDir> {
    std::fs::create_dir_all(layout::stores(paths))
        .with_context(|| format!("creating {}", layout::stores(paths).display()))?;
    if let Ok(entries) = std::fs::read_dir(layout::stores(paths)) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(".portalis-staging-")
            {
                let _ = crate::util::make_tree_writable(&entry.path());
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
    let staging = tempfile::Builder::new()
        .prefix(".portalis-staging-")
        .tempdir_in(layout::stores(paths))
        .with_context(|| "creating a store staging directory")?;
    Ok(staging)
}

/// Runs the package lifecycle hooks and publishes the staged store.
/// `commit_started` brackets the publication itself.
pub(super) fn finalize(
    paths: &Paths,
    staging: &tempfile::TempDir,
    archive_sha256: String,
    mut plan: StorePlan,
    mode: &crate::store::lifecycle::LifecycleMode,
    _lock: &WriteLock,
) -> Result<Installed> {
    crate::elf::ensure_compatible_tree(&staging.path().join("root"))?;
    crate::store::lifecycle::execute_install(paths, &mut plan, &staging.path().join("root"), mode)?;
    strip_store_write_bits(&mut plan);
    let fingerprint = crate::store::plan::plan_fingerprint(&plan);
    let id = layout::fingerprinted_store_id(
        &plan.metadata.name,
        &plan.metadata.version,
        &archive_sha256,
        &fingerprint,
    );
    let entry = find_entry(&plan);
    let commit_started = std::time::Instant::now();
    if progress::store_flow_active() {
        progress::enter_phase(4);
    }
    let installed = publish_store(paths, staging, id, archive_sha256, plan, entry, _lock)?;
    crate::say!(
        "lifecycle timing transaction commit {}ms",
        commit_started.elapsed().as_millis()
    );
    Ok(installed)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_plan(
    paths: &Paths,
    metadata: &PackageMetadata,
    archive_sha256: String,
    host: &dyn HostIndex,
    payload_root: &Path,
    declared_metadata: payload::PayloadMetadata,
    add_links: impl FnOnce(&mut StorePlan) -> Result<()>,
    mode: &crate::store::lifecycle::LifecycleMode,
    _lock: &WriteLock,
) -> Result<Installed> {
    crate::elf::ensure_compatible_tree(payload_root)?;
    let staging = staging_setup(paths)?;
    let mut plan = build_plan_base(metadata, host)?;
    let roots = payload::add_payload_root(&mut plan, payload_root)?;
    payload::apply_declared_metadata(&mut plan, declared_metadata);
    let plan = finalize_plan(
        plan,
        paths,
        &roots,
        add_links,
        &staging.path().join("root"),
        paths.is_user(),
        FinalizeOptions {
            keep_host_entries: host.keeps_host_entries(),
        },
    )?;
    if plan
        .package_lifecycle
        .iter()
        .any(|lifecycle| crate::store::lifecycle::lifecycle_is_cross_format(lifecycle.format))
    {
        crate::store::lifecycle::validate_cross_format_lifecycle(paths, &plan)?;
    }
    finalize(paths, &staging, archive_sha256, plan, mode, _lock)
}

