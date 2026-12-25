//! Persists a built store under the state directory.

use anyhow::{bail, Context, Result};
use std::path::Path;

use super::build;
use super::cas::CasStore;
use super::deb;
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

pub(crate) use entries::{find_entry, is_portalis_launcher, logical_path};

pub(crate) use publish::{publish_store, reconcile_pending_profile, recover_publish};

pub(crate) struct Installed {
    pub(crate) id: String,
    pub(crate) plan: StorePlan,
    pub(crate) entry: Option<String>,
}

pub(crate) fn archive_metadata(archive: &Path) -> Result<PackageMetadata> {
    match super::PackageFormat::detect(archive) {
        Some(super::PackageFormat::Deb) => crate::store::deb::read_metadata(archive),
        Some(super::PackageFormat::Arch) => crate::store::arch::read_metadata(archive),
        Some(super::PackageFormat::Apk) => crate::store::apk::read_metadata(archive),
        Some(super::PackageFormat::Rpm) => crate::store::rpm::read_metadata(archive),
        None => bail!("not a recognized store archive: {}", archive.display()),
    }
}

pub(crate) fn install(
    paths: &Paths,
    archive: &Path,
    archive_sha256: &str,
    host: &dyn HostIndex,
    mode: &crate::store::lifecycle::LifecycleMode,
    _lock: &WriteLock,
) -> Result<Installed> {
    let input = crate::distro::copy_package(archive, "package.deb")?;
    let archive = input.archive.as_path();
    crate::util::set_limits(crate::util::default_limits(&paths.state_dir()));
    let archive_sha256 = archive_sha256.to_string();
    let metadata = deb::read_metadata(archive)?;
    let (staging, cas) = staging_setup(paths)?;
    let mut plan = build::build(
        archive,
        host,
        &cas,
        &staging.path().join("root"),
        paths.is_user(),
    )?;
    if progress::store_flow_active() {
        progress::enter_phase(2);
    }
    let lifecycle =
        crate::store::lifecycle::inspect_debian(archive, &metadata.name, &metadata.version)?;
    if progress::store_flow_active() {
        progress::enter_phase(3);
    }
    plan.package_lifecycle = vec![lifecycle];
    finalize(paths, &staging, archive_sha256, plan, mode, _lock)
}

fn gc_cas(paths: &Paths) {
    if let Err(error) = super::cas::gc(paths) {
        crate::util::warn(format_args!("CAS entries were not reclaimed: {error:#}"));
    }
}

/// Creates the stores directory and a private staging area, returning the
/// CAS handle used while building the store.
fn staging_setup(paths: &Paths) -> Result<(tempfile::TempDir, CasStore)> {
    std::fs::create_dir_all(layout::stores(paths))
        .with_context(|| format!("creating {}", layout::stores(paths).display()))?;
    let staging = tempfile::Builder::new()
        .prefix(".portalis-staging-")
        .tempdir_in(layout::stores(paths))
        .with_context(|| "creating a store staging directory")?;
    let cas = CasStore::new(layout::cas(paths));
    Ok((staging, cas))
}

/// Runs the package lifecycle hooks, publishes the staged store and reclaims
/// unused CAS entries. `commit_started` brackets the publication itself.
fn finalize(
    paths: &Paths,
    staging: &tempfile::TempDir,
    archive_sha256: String,
    mut plan: StorePlan,
    mode: &crate::store::lifecycle::LifecycleMode,
    _lock: &WriteLock,
) -> Result<Installed> {
    crate::store::lifecycle::execute_install(paths, &mut plan, &staging.path().join("root"), mode)?;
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
    gc_cas(paths);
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
    let (staging, cas) = staging_setup(paths)?;
    let mut plan = plan::build_plan(metadata, host, &cas)?;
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
    let roots = payload::add_payload_root(&mut plan, payload_root)?;
    payload::apply_declared_metadata(&mut plan, declared_metadata);
    let missing = plan.retain_elf_closure(&roots)?;
    if !missing.is_empty() {
        crate::util::warn(format_args!(
            "missing shared libraries: {}",
            missing.join(", ")
        ));
    }
    plan.unify_commands()?;
    plan.normalize_privileges()?;
    add_links(&mut plan)?;
    plan::add_usrmerge_host_links(&mut plan)?;
    root::assemble_scope(
        &plan,
        &cas,
        &staging.path().join("root"),
        paths.is_user(),
        false,
    )?;
    finalize(paths, &staging, archive_sha256, plan, mode, _lock)
}
