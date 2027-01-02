//! /etc synchronization entry point.

use super::*;

pub(crate) fn sync_etc(paths: &Paths) -> Result<()> {
    if !paths.allows_host_integration() {
        return Ok(());
    }
    let etc_root = paths.under_path(Path::new("/etc"));
    match fs::symlink_metadata(&etc_root) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
        _ => return Ok(()),
    }
    let name = profile_name(paths);
    let Some(manifest) = read_current_manifest(paths, &name)? else {
        return Ok(());
    };
    let entries = list_entries(paths)?;
    let (candidates, conflicts) = collect_etc_candidates(&entries, &manifest);

    let mut skipped = 0usize;
    let mut issues: Vec<(String, String)> = Vec::new();

    apply_etc_directories(paths, &candidates, &mut skipped, &mut issues);

    for candidate in candidates.values() {
        match &candidate.kind {
            EtcKind::Directory => continue,
            EtcKind::File { sha256 } => {
                let host = match ensure_etc_parent(paths, &candidate.target) {
                    Ok(host) => host,
                    Err(error) => {
                        skipped += 1;
                        issues.push((
                            candidate.target.clone(),
                            format!("failed to prepare parent directory: {error:#}"),
                        ));
                        continue;
                    }
                };
                match fs::symlink_metadata(&host) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        let bytes = match read_source_verified(candidate, sha256) {
                            Ok(bytes) => bytes,
                            Err(error) => {
                                skipped += 1;
                                issues.push((
                                    candidate.target.clone(),
                                    format!("failed to read source: {error:#}"),
                                ));
                                continue;
                            }
                        };
                        if let Err(error) = create_host_file(candidate, &host, &bytes) {
                            skipped += 1;
                            issues.push((
                                candidate.target.clone(),
                                format!("failed to create: {error:#}"),
                            ));
                        }
                    }
                    Ok(meta) if meta.is_file() => {
                        let host_bytes = match fs::read(&host) {
                            Ok(bytes) => bytes,
                            Err(error) => {
                                skipped += 1;
                                issues.push((
                                    candidate.target.clone(),
                                    format!("failed to read host file: {error}"),
                                ));
                                continue;
                            }
                        };
                        let bytes = match read_source_verified(candidate, sha256) {
                            Ok(bytes) => bytes,
                            Err(error) => {
                                skipped += 1;
                                issues.push((
                                    candidate.target.clone(),
                                    format!("failed to read source: {error:#}"),
                                ));
                                continue;
                            }
                        };
                        if bytes == host_bytes {
                            continue;
                        }
                        skipped += 1;
                        issues.push((
                            candidate.target.clone(),
                            format!(
                                "/etc conflict: {} from package {} exists; keeping host file",
                                candidate.target, candidate.package
                            ),
                        ));
                    }
                    Ok(_) => {
                        skipped += 1;
                        issues.push((
                            candidate.target.clone(),
                            format!(
                                "/etc conflict: {} from package {} exists; keeping host file",
                                candidate.target, candidate.package
                            ),
                        ));
                    }
                    Err(error) => {
                        skipped += 1;
                        issues.push((
                            candidate.target.clone(),
                            format!("failed to inspect host path: {error}"),
                        ));
                    }
                }
            }
            EtcKind::Symlink { target: new_target } => {
                let host = match ensure_etc_parent(paths, &candidate.target) {
                    Ok(host) => host,
                    Err(error) => {
                        skipped += 1;
                        issues.push((
                            candidate.target.clone(),
                            format!("failed to prepare parent directory: {error:#}"),
                        ));
                        continue;
                    }
                };
                match fs::symlink_metadata(&host) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        if let Err(error) =
                            validate_etc_link_target(paths, &candidate.target, new_target)
                        {
                            skipped += 1;
                            issues.push((
                                candidate.target.clone(),
                                format!("invalid symlink target: {error:#}"),
                            ));
                            continue;
                        }
                        if let Err(error) = create_host_symlink(candidate, &host, new_target) {
                            skipped += 1;
                            issues.push((
                                candidate.target.clone(),
                                format!("failed to create: {error:#}"),
                            ));
                        }
                    }
                    Ok(meta) if meta.file_type().is_symlink() => {
                        let current = match fs::read_link(&host) {
                            Ok(target) => target,
                            Err(error) => {
                                skipped += 1;
                                issues.push((
                                    candidate.target.clone(),
                                    format!("failed to read host symlink: {error}"),
                                ));
                                continue;
                            }
                        };
                        if current == Path::new(new_target) {
                            continue;
                        }
                        skipped += 1;
                        issues.push((
                            candidate.target.clone(),
                            format!(
                                "/etc conflict: {} from package {} exists; keeping host file",
                                candidate.target, candidate.package
                            ),
                        ));
                    }
                    Ok(_) => {
                        skipped += 1;
                        issues.push((
                            candidate.target.clone(),
                            format!(
                                "/etc conflict: {} from package {} exists; keeping host file",
                                candidate.target, candidate.package
                            ),
                        ));
                    }
                    Err(error) => {
                        skipped += 1;
                        issues.push((
                            candidate.target.clone(),
                            format!("failed to inspect host path: {error}"),
                        ));
                    }
                }
            }
        }
    }

    if skipped > 0 || conflicts > 0 {
        crate::util::warn(format_args!(
            "/etc sync skipped {skipped}, conflicts {conflicts}"
        ));
    }
    if !issues.is_empty() {
        for (path, reason) in issues.iter().take(10) {
            crate::util::warn(format_args!("/etc sync: {path}: {reason}"));
        }
        if issues.len() > 10 {
            crate::util::warn(format_args!("... and {} more", issues.len() - 10));
        }
    }
    Ok(())
}
