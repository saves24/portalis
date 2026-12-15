use anyhow::{bail, Result};
use std::collections::BTreeSet;
use std::path::PathBuf;

use super::selected;
use crate::container::permission_data::PermissionSet;
use crate::container::layout::ContainerEntry;
use crate::container::policy::Policy;
use crate::container::{host_integration, install, launcher, layout};
use crate::paths::Paths;

pub(super) struct LauncherChange {
    pub(super) qualified: PathBuf,
    pub(super) bare: PathBuf,
    pub(super) target: String,
    pub(super) activate_bare: bool,
    pub(super) old_qualified: Option<Vec<u8>>,
    pub(super) old_bare: Option<Vec<u8>>,
}

pub(super) struct Change {
    pub(super) entry: ContainerEntry,
    pub(super) old_manifest: Vec<u8>,
    pub(super) manifest_path: PathBuf,
    pub(super) policy: Policy,
    pub(super) qualified: PathBuf,
    pub(super) bare: PathBuf,
    pub(super) qualified_active: bool,
    pub(super) old_qualified: Option<Vec<u8>>,
    pub(super) old_bare: Option<Vec<u8>>,
    pub(super) command_launchers: Vec<LauncherChange>,
    pub(super) create_os_release: bool,
}


pub(super) struct PlannedChanges {
    pub(super) changes: Vec<Change>,
    pub(super) all_entries: Vec<ContainerEntry>,
}

pub(super) fn plan_changes<F>(
    paths: &Paths,
    selectors: &[String],
    update: F,
) -> Result<PlannedChanges>
where
    F: Fn(&mut PermissionSet) -> Result<()>,
{
    let entries = selected(paths, selectors)?;
    if entries.is_empty() {
        bail!("no container selectors");
    }

    // Validate and build all changes before writing anything.
    let all_entries = layout::list_entries(paths)?;
    let mut planned_bare = BTreeSet::new();
    let mut changes = Vec::new();
    for mut entry in entries {
        let mut next = entry.manifest.clone();
        update(&mut next.permissions)?;
        let policy = next.permissions.policy()?;
        let name = next.plan.metadata.name.clone();
        let root = layout::root(paths, &entry.id);
        let manifest_path = layout::manifest_path(paths, &entry.id);
        let old_manifest = layout::read_manifest_bytes(paths, &entry.id)?;
        let create_os_release = next.permissions.get("system.info.os_release")?
            && !root.join("etc/os-release").exists();
        let mut command_launchers = Vec::new();
        let mut qualified = PathBuf::new();
        let mut bare = PathBuf::new();
        let mut qualified_active = false;
        let mut old_qualified = None;
        let mut old_bare = None;
        if next.commands.is_empty() {
            let target = next.entry.clone();
            qualified = layout::qualified_launcher(paths, &name, layout::short_id(&entry.id));
            bare = layout::launcher_path(paths, &next);
            qualified_active = target.is_some()
                && layout::active_id(paths, &name)?.as_deref() == Some(entry.id.as_str());
            old_qualified = install::read_optional_entry(&qualified)?;
            if old_qualified
                .as_deref()
                .is_some_and(|body| !install::is_portalis_launcher(body))
            {
                bail!(
                    "refusing to replace {}; it is not a Portalis launcher",
                    qualified.display()
                );
            }
            old_bare = if qualified_active {
                install::read_optional_entry(&bare)?
            } else {
                None
            };
            if old_bare
                .as_deref()
                .is_some_and(|body| !install::is_portalis_launcher(body))
            {
                bail!(
                    "refusing to replace {}; it is not a Portalis launcher",
                    bare.display()
                );
            }
            if let Some(target) = target {
                launcher::script("container", &name, &root, &target, &policy)?;
            }
        } else {
            let active = layout::active_id(paths, &name)?.as_deref() == Some(entry.id.as_str());
            for target in layout::launcher_commands(&next) {
                let Some(command) = layout::command_name(&target) else {
                    continue;
                };
                let qualified_path = layout::command_qualified_launcher(
                    paths,
                    &command,
                    layout::short_id(&entry.id),
                );
                let old_qualified = install::read_optional_entry(&qualified_path)?;
                if old_qualified
                    .as_deref()
                    .is_some_and(|body| !install::is_portalis_launcher(body))
                {
                    bail!(
                        "refusing to replace {}; it is not a Portalis launcher",
                        qualified_path.display()
                    );
                }
                let bare_path =
                    install::command_bare_path(paths, &next.plan, &target, &command);
                let mut activate_bare = active
                    && !host_integration::bare_launcher_conflict(
                        paths,
                        &command,
                        &name,
                        &entry.id,
                        &all_entries,
                    )?;
                if activate_bare && !planned_bare.insert(bare_path.clone()) {
                    activate_bare = false;
                }
                let old_bare = if activate_bare {
                    install::read_optional_entry(&bare_path)?
                } else {
                    None
                };
                if old_bare
                    .as_deref()
                    .is_some_and(|body| !install::is_portalis_launcher(body))
                {
                    continue;
                }
                launcher::script("container", &name, &root, &target, &policy)?;
                command_launchers.push(LauncherChange {
                    qualified: qualified_path,
                    bare: bare_path,
                    target,
                    activate_bare,
                    old_qualified,
                    old_bare,
                });
            }
        }
        entry.manifest = next;
        changes.push(Change {
            entry,
            old_manifest,
            manifest_path,
            policy,
            qualified,
            bare,
            qualified_active,
            old_qualified,
            old_bare,
            command_launchers,
            create_os_release,
        });
    }

    Ok(PlannedChanges { changes, all_entries })
}
