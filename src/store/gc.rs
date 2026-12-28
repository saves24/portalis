//! GC roots and plans: single source of truth for what clean/doctor protect.

use anyhow::Result;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use crate::paths::Paths;
use crate::store::clean::{InactiveBuildCache, InactiveStores};

/// Stores that must not be reclaimed, plus whether a store transaction is in flight.
pub(crate) struct GcRoots {
    pub(crate) store_ids: BTreeSet<String>,
    pub(crate) pending_transaction: bool,
}

/// Computes GC roots: protected store ids, live run-record stores, and pending transactions.
pub(crate) fn roots(paths: &Paths) -> Result<GcRoots> {
    let mut store_ids = crate::profile::protected_store_ids(paths)?;
    let entries = super::layout::list_entries(paths)?;
    let path_to_id: HashMap<std::path::PathBuf, String> = entries
        .into_iter()
        .map(|entry| (entry.path, entry.id))
        .collect();
    for (_, record) in super::runtime_status::run_records(paths)? {
        if (record.state == "running" || record.state == "stopped")
            && super::runtime_status::stale_reason(&record).is_none()
        {
            if let Some(id) = path_to_id.get(Path::new(&record.store_root)) {
                store_ids.insert(id.clone());
            }
        }
    }
    let pending_transaction = super::cas::has_pending_transaction(paths)?;
    Ok(GcRoots {
        store_ids,
        pending_transaction,
    })
}

/// Inactive stores and build caches computed once for a clean/doctor run.
pub(crate) struct GcPlan {
    pub(crate) roots: GcRoots,
    pub(crate) inactive: InactiveStores,
    pub(crate) build_cache: InactiveBuildCache,
}

/// Builds the GC plan shared by clean and doctor.
pub(crate) fn plan(paths: &Paths) -> Result<GcPlan> {
    let roots = roots(paths)?;
    let inactive = super::clean::inactive_stores(paths, &roots)?;
    let build_cache = super::clean::inactive_build_cache(paths)?;
    Ok(GcPlan {
        roots,
        inactive,
        build_cache,
    })
}
