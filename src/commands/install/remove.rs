use anyhow::{bail, Result};

use crate::db;
use crate::install;
use crate::paths::Paths;

/// The switches a remove command carries.
pub(crate) struct RemoveOptions {
    pub(crate) purge: bool,
    pub(crate) pending_only: bool,
    pub(crate) force: bool,
    pub(crate) container: bool,
}

/// Removes an application container. The caller has already taken the state
/// lock and recovered pending work.
pub(crate) fn container_remove(name: &str, options: &RemoveOptions, paths: &Paths) -> Result<()> {
    if options.pending_only || options.purge {
        bail!("--container takes one <software>@<id> selector or all");
    }
    if options.force {
        bail!("--force is not supported with --container");
    }
    if name == "all" {
        let removed = crate::container::remove::remove_all(paths)?;
        if removed.is_empty() {
            say!("no containers");
        } else {
            for selector in &removed {
                say!("container removed {selector}");
            }
            say!("removed {} container(s)", removed.len());
        }
        return Ok(());
    }
    let selector = crate::container::remove::remove(paths, name)?;
    say!("container removed {selector}");
    Ok(())
}

/// Routes a remove between the host and an application container.
pub(crate) fn remove_dispatch(
    name: String,
    options: &RemoveOptions,
    paths: &Paths,
    db: &mut db::Db,
) -> Result<()> {
    if options.container {
        return container_remove(&name, options, paths);
    }
    if options.pending_only && (options.purge || options.force) {
        bail!(
            "--pending only drops a staged copy; --purge and --force apply to an installed package"
        );
    }
    if options.pending_only {
        return install::drop_staged(&name, db);
    }
    install::ensure_index(db, paths)?;
    install::sync_depends(db, paths)?;
    install::remove(&name, db, paths, options.purge, options.force)
}
