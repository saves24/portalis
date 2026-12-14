//! Removes inactive application containers.

use anyhow::Result;
use std::collections::BTreeMap;

use super::layout;
use crate::paths::Paths;

pub(crate) fn clean(paths: &Paths, yes: bool) -> Result<()> {
    let entries = layout::list_entries(paths)?;
    if entries.is_empty() {
        say!("no containers");
        return Ok(());
    }
    let mut groups: BTreeMap<String, Vec<layout::ContainerEntry>> = BTreeMap::new();
    for entry in entries {
        let name = entry.manifest.plan.metadata.name.clone();
        groups.entry(name).or_default().push(entry);
    }
    let mut inactive = Vec::new();
    for (name, candidates) in groups {
        let active_id = super::remove::validate_active_entry(paths, &name, &candidates)?;
        if active_id.is_none() {
            say!("kept    {name}: no active launcher identifies which container to retain");
            continue;
        }
        for entry in candidates {
            if entry.archived || active_id.as_deref() == Some(entry.id.as_str()) {
                continue;
            }
            inactive.push(entry);
        }
    }
    if inactive.is_empty() {
        say!("no inactive containers");
    } else {
        if yes {
            super::remove::remove_entries(paths, &inactive)?;
        }
        for entry in &inactive {
            let selector = layout::selector(&entry.manifest.plan.metadata.name, &entry.id);
            if yes {
                say!(
                    "removed  {selector} {}",
                    entry.manifest.plan.metadata.version
                );
            } else {
                say!(
                    "inactive {selector} {}",
                    entry.manifest.plan.metadata.version
                );
            }
        }
        if yes {
            say!("removed {} container(s)", inactive.len());
        } else {
            say!("would remove {} container(s)", inactive.len());
            say!("re-run with --yes to delete");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::layout;
    use crate::container::plan::{ContainerPlan, PackageMetadata};

    #[test]
    fn keeps_all_versions_when_no_launcher_identifies_the_active_one() {
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let id = layout::container_id("app", "1", archive_sha256);
        let directory = layout::directory(&paths, &id);
        std::fs::create_dir_all(&directory).unwrap();
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: Vec::new(),
            missing: Vec::new(),
        };
        layout::write_manifest_at(
            &layout::manifest(&paths, &id),
            &id,
            archive_sha256.into(),
            None,
            &plan,
        )
        .unwrap();

        clean(&paths, true).unwrap();

        assert!(directory.exists());
        assert!(layout::read_manifest(&paths, &id).is_ok());
    }
}
