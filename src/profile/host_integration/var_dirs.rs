use std::collections::BTreeSet;

use anyhow::Result;

use crate::paths::Paths;
use crate::profile::model::{profile_name, read_current_manifest};
use crate::store::layout::list_entries;

use super::tmpfiles_config_dir_rules;
use super::{owned_config_link, ConfigKind};

pub(crate) fn tmpfiles_managed_var_dirs(paths: &Paths) -> Result<BTreeSet<String>> {
    let Some(manifest) = read_current_manifest(paths, &profile_name(paths))? else {
        return Ok(BTreeSet::new());
    };
    let entries = list_entries(paths)?;
    let mut tmpfiles = BTreeSet::new();
    for member in &manifest.members {
        if !member.active {
            continue;
        }
        let Some(entry) = entries.iter().find(|entry| entry.id == member.store_id.as_str()) else {
            continue;
        };
        let Some(capability) = &entry.manifest.runtime_capability else {
            continue;
        };
        tmpfiles.extend(capability.tmpfiles.iter().cloned());
    }

    let mut dirs = BTreeSet::new();
    for target in &tmpfiles {
        let Some(host) = owned_config_link(paths, target, ConfigKind::Tmpfiles) else {
            continue;
        };
        let text = match std::fs::read_to_string(&host) {
            Ok(text) => text,
            Err(error) => {
                crate::util::warn(format_args!(
                    "tmpfiles config {} is not valid UTF-8 ({error}); skipping",
                    host.display()
                ));
                continue;
            }
        };
        let parsed = match tmpfiles_config_dir_rules(&text) {
            Ok(parsed) => parsed,
            Err(error) => {
                crate::util::warn(format_args!(
                    "tmpfiles config {} rejected: {error}; skipping",
                    host.display()
                ));
                continue;
            }
        };
        dirs.extend(parsed);
    }
    Ok(dirs)
}
