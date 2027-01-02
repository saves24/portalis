//! Host-side synchronization after profile activation.

use crate::paths::Paths;

/// Syncs host links, host integration, /var directories, and /etc defaults.
/// Every stage is best-effort: failures are reported as warnings and
/// activation continues.
pub(crate) fn sync_host_state(paths: &Paths) {
    let links_synced = match crate::profile::host_links::sync(paths) {
        Ok(()) => true,
        Err(error) => {
            crate::util::warn(format_args!("host link sync failed: {error:#}; continuing"));
            false
        }
    };
    if let Err(error) = crate::profile::var_dirs::preflight(paths) {
        crate::util::warn(format_args!(
            "var directory preflight failed: {error:#}; continuing"
        ));
    }
    if links_synced {
        if let Err(error) = crate::profile::host_integration::apply(paths) {
            crate::util::warn(format_args!(
                "host integration apply failed: {error:#}; continuing"
            ));
        }
    }
    if let Err(error) = crate::profile::var_dirs::sync(paths) {
        crate::util::warn(format_args!(
            "var directory sync failed: {error:#}; continuing"
        ));
    }
    if let Err(error) = crate::profile::host_integration::sync_etc(paths) {
        crate::util::warn(format_args!(
            "/etc configuration sync failed: {error:#}; continuing"
        ));
    }
}

/// Re-syncs host state for the active generation.
pub(crate) fn reconcile_host_state(paths: &Paths) {
    sync_host_state(paths);
}
