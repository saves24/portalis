//! Builds a store plan and its root from an archive.

use anyhow::Result;
use std::path::Path;

use super::cas::CasStore;
use super::host::HostIndex;
use super::install::{build_plan_base, finalize_plan};
use super::payload;
use super::plan::StorePlan;

pub(crate) fn build(
    archive: &Path,
    host: &dyn HostIndex,
    cas: &CasStore,
    root_path: &Path,
    user_scope: bool,
) -> Result<StorePlan> {
    let metadata = super::deb::read_metadata(archive)?;
    let mut plan = build_plan_base(&metadata, host)?;
    let (roots, _payload_work) = payload::add_package_payload(&mut plan, archive)?;
    finalize_plan(plan, &roots, |_| Ok(()), cas, root_path, user_scope, false)
}

