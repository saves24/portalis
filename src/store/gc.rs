//! GC roots and plans: single source of truth for what clean/doctor protect.

use anyhow::Result;
use std::collections::BTreeSet;

use crate::paths::Paths;
use crate::store::clean::{InactiveBuildCache, InactiveStores};

/// Stores that must not be reclaimed.
pub(crate) struct GcRoots {
    pub(crate) store_ids: BTreeSet<String>,
}

/// Computes GC roots: store ids referenced by profiles and build dependencies.
pub(crate) fn roots(paths: &Paths) -> Result<GcRoots> {
    Ok(GcRoots {
        store_ids: crate::profile::protected_store_ids(paths)?,
    })
}

/// Inactive stores and build caches computed once for a clean/doctor run.
pub(crate) struct GcPlan {
    pub(crate) inactive: InactiveStores,
    pub(crate) build_cache: InactiveBuildCache,
}

/// Builds the GC plan shared by clean and doctor.
pub(crate) fn plan(paths: &Paths) -> Result<GcPlan> {
    let roots = roots(paths)?;
    let inactive = super::clean::inactive_stores(paths, &roots)?;
    let build_cache = super::clean::inactive_build_cache(paths)?;
    Ok(GcPlan {
        inactive,
        build_cache,
    })
}