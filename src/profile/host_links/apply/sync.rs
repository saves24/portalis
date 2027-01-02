//! Host link synchronization entry points.

use super::*;

pub(crate) fn sync(paths: &Paths) -> Result<()> {
    if paths.root != Path::new("/") && !paths.is_user() {
        return Ok(());
    }
    sync_in(paths)
}

fn previous_desired_tree(
    paths: &Paths,
    name: &str,
    current_sw: &Path,
) -> Result<Option<DesiredTree>> {
    let Some(previous) = crate::profile::model::previous_generation(paths, name)? else {
        return Ok(None);
    };
    if crate::profile::model::current_generation(paths, name) == Some(previous) {
        return Ok(None);
    }
    Ok(Some(desired_tree_for_generation(
        paths, name, previous, current_sw,
    )?))
}

fn clear_without_tree(
    paths: &Paths,
    name: &str,
    profile_root: &Path,
    logical_dirs: &[&str],
    previous_tree: Option<&DesiredTree>,
) -> Result<()> {
    let previous_dirs: &[PathBuf] = previous_tree
        .map(|tree| tree.dirs.as_slice())
        .unwrap_or(&[]);
    cleanup_stale(logical_dirs, paths, profile_root, &[])?;
    cleanup_stale_host_dirs(paths, previous_dirs, &[])?;
    remove_legacy_state_file(paths, name);
    Ok(())
}

pub(crate) fn sync_in(paths: &Paths) -> Result<()> {
    let name = profile_name(paths);
    let profile_root = profile_dir(paths, &name);
    let logical_dirs: Vec<&str> = link_dirs(paths)
        .iter()
        .map(|(_, logical)| *logical)
        .collect();
    let current_link = current_path(paths, &name);
    // Follow the `current` symlink only to verify the generation exists; the
    // host link targets stay on the stable logical `current/sw` path so a
    // generation switch does not require rewriting every host link.
    let tree_root = current_link.join("sw");
    let previous_tree = previous_desired_tree(paths, &name, &tree_root)?;
    let current = match fs::metadata(&current_link) {
        Ok(current) => current,
        Err(_) => {
            clear_without_tree(
                paths,
                &name,
                &profile_root,
                &logical_dirs,
                previous_tree.as_ref(),
            )?;
            return Ok(());
        }
    };
    if !current.is_dir() {
        clear_without_tree(
            paths,
            &name,
            &profile_root,
            &logical_dirs,
            previous_tree.as_ref(),
        )?;
        return Ok(());
    }
    if !tree_root.is_dir() {
        clear_without_tree(
            paths,
            &name,
            &profile_root,
            &logical_dirs,
            previous_tree.as_ref(),
        )?;
        return Ok(());
    }
    let desired_tree = desired_tree(paths, &tree_root)?;

    let _dirs_changed = sync_host_dirs(paths, &desired_tree.dirs)?;

    // Detect multiple desired links resolving to the same actual host path
    // (e.g. sw/bin/foo and sw/sbin/foo both mapping to the same host file)
    // with different targets, which would make linking non-deterministic.
    {
        let mut seen: BTreeMap<PathBuf, &Desired> = BTreeMap::new();
        for want in &desired_tree.links {
            let host = want.host_path(paths);
            if let Some(previous) = seen.get(&host) {
                if previous.target != want.target {
                    bail!(
                        "multiple package paths map to the same host path {}: {} and {} have different targets; cannot link them deterministically",
                        host.display(),
                        previous.target.display(),
                        want.target.display()
                    );
                }
            } else {
                seen.insert(host, want);
            }
        }
    }

    let mut links_changed = ensure_links(&profile_root, paths, &desired_tree.links)?;

    let previous_links: &[Desired] = previous_tree
        .as_ref()
        .map(|tree| tree.links.as_slice())
        .unwrap_or(&[]);
    let previous_dirs: &[PathBuf] = previous_tree
        .as_ref()
        .map(|tree| tree.dirs.as_slice())
        .unwrap_or(&[]);
    let mut cleaned = cleanup_previous_links(paths, previous_links, &desired_tree.links)?;
    cleaned |= cleanup_stale(&logical_dirs, paths, &profile_root, &desired_tree.links)?;
    let dirs_cleaned = cleanup_stale_host_dirs(paths, previous_dirs, &desired_tree.dirs)?;

    let drop_in_changed = if paths.root == Path::new("/") && !paths.is_user() {
        sync_systemd_store_drop_ins(&profile_root, paths, &desired_tree.links)?
    } else {
        false
    };
    links_changed = links_changed || drop_in_changed;

    remove_legacy_state_file(paths, &name);

    let systemd_dirs = [
        Path::new("/usr/lib/systemd/system"),
        Path::new("/usr/lib/systemd/user"),
    ];
    let systemd_units_linked = desired_tree.links.iter().any(|want| {
        systemd_dirs
            .iter()
            .any(|dir| want.host_path(paths).starts_with(dir))
    });
    // A generation switch may leave the host links unchanged (stable
    // `current/sw` targets) yet still change which units are active, so
    // reload whenever systemd unit links are involved.
    if (systemd_units_linked || drop_in_changed) && !reload_systemd() {
        crate::util::note(
            "note: systemd unit links changed; run 'sudo systemctl daemon-reload' to apply changes",
        );
    }

    let sysusers_dir = Path::new("/usr/lib/sysusers.d");
    if (links_changed || cleaned || dirs_cleaned)
        && desired_tree
            .links
            .iter()
            .any(|want| want.host_path(paths).starts_with(sysusers_dir))
    {
        crate::util::note(
            "note: sysusers.d unit linked; systemd-sysusers is applied during activation when available",
        );
    }

    Ok(())
}
