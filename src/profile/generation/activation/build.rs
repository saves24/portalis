//! Generation manifest and tree construction.

use super::*;

pub(crate) fn rebuild_generation_tree(
    paths: &Paths,
    name: &str,
    generation: u64,
    manifest: &ProfileManifest,
) -> Result<()> {
    let entries = layout::list_entries(paths)?;
    let mut tree_members = Vec::new();
    for member in &manifest.members {
        let entry = entries
            .iter()
            .find(|entry| entry.id == member.store_id.as_str());
        let Some(entry) = entry else {
            bail!(
                "profile member {} store_id {} is missing",
                member.name,
                member.store_id
            );
        };
        let store_root = entry.path.clone();
        tree_members.push((member.clone(), store_root, entry.manifest.clone()));
    }

    let gen = generation_dir(paths, name, generation);
    let staging = gen.join(format!(".sw-rebuild-{}", std::process::id()));
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).with_context(|| format!("creating {}", staging.display()))?;
    if let Err(error) = build_tree(paths, &staging, &tree_members) {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    let new_sw = staging.join("sw");
    let old_sw = gen.join("sw");
    let old_backup = gen.join(format!(".sw-old-{}", std::process::id()));
    let had_old = old_sw.symlink_metadata().is_ok();
    let swap = (|| -> Result<()> {
        if had_old {
            fs::rename(&old_sw, &old_backup).with_context(|| {
                format!("renaming {} to {}", old_sw.display(), old_backup.display())
            })?;
        }
        if let Err(error) = fs::rename(&new_sw, &old_sw) {
            let error = anyhow::anyhow!(
                "renaming {} to {}: {error}",
                new_sw.display(),
                old_sw.display()
            );
            if had_old {
                // Keep the old backup if restore fails.
                match fs::rename(&old_backup, &old_sw) {
                    Ok(()) => return Err(error),
                    Err(restore_error) => {
                        return Err(anyhow::anyhow!(
                            "sw tree swap failed and restoring the old tree from {} also failed ({restore_error}); {} was left in place; swap error: {error}",
                            old_backup.display(),
                            old_backup.display()
                        ));
                    }
                }
            }
            return Err(error);
        }
        Ok(())
    })();
    if let Err(error) = swap {
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    if let Err(error) = crate::util::sync_dir(&gen) {
        let error = anyhow::anyhow!("syncing directory {}: {error}", gen.display());
        let _ = fs::remove_dir_all(&staging);
        return Err(error);
    }
    let _ = fs::remove_dir_all(&staging);
    if had_old {
        let _ = fs::remove_dir_all(&old_backup);
    }
    Ok(())
}

pub(super) fn build_generation(
    paths: &Paths,
    staging: &Path,
    name: &str,
    generation: u64,
    members: Vec<ProfileMember>,
    entries: Vec<layout::StoreEntry>,
) -> Result<()> {
    fs::create_dir_all(staging).with_context(|| format!("creating {}", staging.display()))?;

    let mut tree_members = Vec::new();
    for (member, entry) in members.iter().zip(&entries) {
        let store_root = entry.path.clone();
        tree_members.push((member.clone(), store_root, entry.manifest.clone()));
    }
    build_tree(paths, staging, &tree_members)?;

    let manifest = ProfileManifest {
        schema: PROFILE_SCHEMA,
        profile: name.to_string(),
        generation,
        created_at: now_unix(),
        members,
    };
    write_manifest(&manifest_path_in_generation(staging), &manifest)?;
    Ok(())
}
