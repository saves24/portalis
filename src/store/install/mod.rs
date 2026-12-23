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

mod entries;
mod publish;
mod state;

pub(crate) use entries::{
    active_command_launchers, archived_command_launchers, command_bare_path, find_entry,
    is_portalis_launcher, logical_path, read_optional_entry, restore_entry,
};
#[cfg(test)]
use publish::{create_publish_transaction, PublishJournal};
pub(crate) use publish::{publish_store, publish_store_layers, recover_publish};
pub(crate) use state::preserve_store_state;

pub(crate) struct Installed {
    pub(crate) id: String,
    pub(crate) plan: StorePlan,
    pub(crate) entry: Option<String>,
    pub(crate) runtime_available: bool,
}

pub(crate) fn archive_metadata(archive: &Path) -> Result<PackageMetadata> {
    if crate::store::deb::is_deb(archive) {
        return crate::store::deb::read_metadata(archive);
    }
    if crate::store::arch::is_arch(archive) {
        return crate::store::arch::read_metadata(archive);
    }
    if crate::store::apk::is_apk(archive) {
        return crate::store::apk::read_metadata(archive);
    }
    if crate::store::rpm::is_rpm(archive) {
        return crate::store::rpm::read_metadata(archive);
    }
    bail!("not a recognized store archive: {}", archive.display())
}

pub(crate) fn install(
    paths: &Paths,
    archive: &Path,
    archive_sha256: &str,
    host: &dyn HostIndex,
    mode: &crate::store::lifecycle::LifecycleMode,
) -> Result<Installed> {
    let input = crate::distro::copy_package(archive, "package.deb")?;
    let archive = input.archive.as_path();
    crate::util::set_limits(crate::util::default_limits(&paths.state_dir()));
    let archive_sha256 = archive_sha256.to_string();
    let metadata = deb::read_metadata(archive)?;
    let id = layout::store_id(&metadata.name, &metadata.version, &archive_sha256);
    std::fs::create_dir_all(layout::stores(paths))
        .with_context(|| format!("creating {}", layout::stores(paths).display()))?;
    let staging = tempfile::Builder::new()
        .prefix(".portalis-staging-")
        .tempdir_in(layout::stores(paths))
        .with_context(|| "creating a store staging directory")?;
    let cas = CasStore::new(layout::cas(paths));
    let mut plan = build::build(archive, host, &cas, &staging.path().join("root"), paths.is_user())?;
    let lifecycle =
        crate::store::lifecycle::inspect_debian(archive, &metadata.name, &metadata.version)?;
    plan.package_lifecycle = vec![lifecycle];
    crate::store::lifecycle::execute_install(paths, &mut plan, &staging.path().join("root"), mode)?;
    let entry = find_entry(&plan);
    let commit_started = std::time::Instant::now();
    let installed = publish_store(paths, &staging, id, archive_sha256, plan, entry)?;
    crate::say!(
        "lifecycle timing transaction commit {}ms",
        commit_started.elapsed().as_millis()
    );
    gc_cas(paths);
    Ok(installed)
}

fn gc_cas(paths: &Paths) {
    if let Err(error) = super::cas::gc(paths) {
        crate::util::warn(format_args!("CAS entries were not reclaimed: {error:#}"));
    }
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
) -> Result<Installed> {
    let id = layout::store_id(&metadata.name, &metadata.version, &archive_sha256);
    std::fs::create_dir_all(layout::stores(paths))
        .with_context(|| format!("creating {}", layout::stores(paths).display()))?;
    let staging = tempfile::Builder::new()
        .prefix(".portalis-staging-")
        .tempdir_in(layout::stores(paths))
        .with_context(|| "creating a store staging directory")?;
    let cas = CasStore::new(layout::cas(paths));
    let mut plan = plan::build_plan(metadata, host, &cas)?;
    if !plan.is_complete() {
        let missing = plan
            .missing
            .iter()
            .map(|item| format!("{} (required by {})", item.package, item.required_by))
            .collect::<Vec<_>>()
            .join(", ");
        bail!("missing host dependencies: {missing}");
    }
    let roots = payload::add_payload_root(&mut plan, payload_root, &cas)?;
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
    root::assemble_scope(&plan, &cas, &staging.path().join("root"), paths.is_user())?;
    crate::store::lifecycle::execute_install(paths, &mut plan, &staging.path().join("root"), mode)?;
    let entry = find_entry(&plan);
    let commit_started = std::time::Instant::now();
    let installed = publish_store(paths, &staging, id, archive_sha256, plan, entry)?;
    crate::say!(
        "lifecycle timing transaction commit {}ms",
        commit_started.elapsed().as_millis()
    );
    gc_cas(paths);
    Ok(installed)
}

#[cfg(test)]
mod tests;
