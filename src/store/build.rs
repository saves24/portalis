//! Builds a store plan and its root from an archive.

use anyhow::Result;
use std::path::Path;

use super::cas::CasStore;
use super::deb;
use super::host::HostIndex;
use super::payload;
use super::plan::{self, StorePlan};
use super::root;

pub(crate) fn build(
    archive: &Path,
    host: &dyn HostIndex,
    cas: &CasStore,
    root_path: &Path,
    user_scope: bool,
) -> Result<StorePlan> {
    let metadata = deb::read_metadata(archive)?;
    let mut plan = plan::build_plan(&metadata, host, cas)?;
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
    let (roots, _payload_work) = payload::add_package_payload(&mut plan, archive)?;
    let missing = plan.retain_elf_closure(&roots)?;
    if !missing.is_empty() {
        crate::util::warn(format_args!(
            "missing shared libraries: {}",
            missing.join(", ")
        ));
    }
    plan.unify_commands()?;
    plan.normalize_privileges()?;
    plan::add_usrmerge_host_links(&mut plan)?;
    root::assemble_scope(&plan, cas, root_path, user_scope, false)?;
    Ok(plan)
}
