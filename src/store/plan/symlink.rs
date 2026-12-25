use super::{PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};
use crate::store::command_paths::is_command_path;
use anyhow::Result;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

pub(crate) fn map_link_target(original: &str, link: &str) -> Result<String> {
    let parent = Path::new(original).parent().unwrap_or(Path::new("/"));
    let resolved = if link.starts_with('/') {
        PathBuf::from(link)
    } else {
        parent.join(link)
    };
    let normalized = normalize_lexical(&resolved)?;
    let text = normalized.to_string_lossy();
    if is_command_path(&text) {
        if let Some(name) = normalized.file_name().and_then(|name| name.to_str()) {
            return Ok(format!("/usr/bin/{name}"));
        }
    }
    if link.starts_with('/') {
        Ok(text.into_owned())
    } else {
        Ok(relative_from(Path::new("/usr/bin"), &normalized))
    }
}

pub(crate) fn resolve_plan_symlink_target(link_path: &str, link_target: &str) -> Option<String> {
    let resolved = if link_target.starts_with('/') {
        PathBuf::from(link_target)
    } else {
        let parent = Path::new(link_path).parent().unwrap_or(Path::new("/"));
        parent.join(link_target)
    };
    let mut result = PathBuf::from("/");
    for component in resolved.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => result.push(name),
            Component::ParentDir => {
                if !result.pop() {
                    return None;
                }
            }
            Component::Prefix(_) => return None,
        }
    }
    let text = result.to_string_lossy();
    let text = text.trim_end_matches('/');
    if text.is_empty() {
        return Some("/".to_string());
    }
    Some(text.to_string())
}

fn normalize_lexical(path: &Path) -> Result<PathBuf> {
    let mut result = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => result.push(name),
            Component::ParentDir => {
                if !result.pop() {
                    anyhow::bail!("path climbs out of the root: {}", path.display());
                }
            }
            Component::Prefix(_) => {
                anyhow::bail!("unsupported path prefix: {}", path.display())
            }
        }
    }
    Ok(result)
}

fn relative_from(from_dir: &Path, target: &Path) -> String {
    fn normal_parts(path: &Path) -> Vec<&OsStr> {
        path.components()
            .filter_map(|component| match component {
                Component::Normal(name) => Some(name),
                _ => None,
            })
            .collect()
    }
    let from = normal_parts(from_dir);
    let to = normal_parts(target);
    let common = from
        .iter()
        .zip(to.iter())
        .take_while(|(left, right)| left == right)
        .count();
    let mut result: Vec<String> = Vec::new();
    for _ in common..from.len() {
        result.push("..".into());
    }
    for part in &to[common..] {
        result.push(part.to_string_lossy().into_owned());
    }
    if result.is_empty() {
        ".".into()
    } else {
        result.join("/")
    }
}

/// Adds host usrmerge compatibility links so dynamic ELF interpreters and
/// shebangs reach the canonical `/usr` paths stored in the store.
pub(crate) fn add_usrmerge_host_links(plan: &mut StorePlan) -> Result<()> {
    let needed = plan.entries.iter().any(|entry| {
        entry.target.starts_with("/usr/bin/")
            || entry.target.starts_with("/usr/sbin/")
            || entry.target.starts_with("/usr/lib/")
            || entry.target.starts_with("/usr/lib64/")
    });
    if !needed {
        return Ok(());
    }
    for name in ["bin", "sbin", "lib", "lib64"] {
        let target = format!("/{name}");
        let alias_prefix = format!("/{name}/");
        if plan
            .entries
            .iter()
            .any(|entry| entry.target == target || entry.target.starts_with(&alias_prefix))
        {
            continue;
        }
        let source = Path::new(&target);
        let Ok(metadata) = fs::symlink_metadata(source) else {
            continue;
        };
        if !metadata.file_type().is_symlink() {
            continue;
        }
        let Ok(link) = fs::read_link(source) else {
            continue;
        };
        let Some(link_text) = link.to_str() else {
            continue;
        };
        let normalized = link_text.trim_start_matches('/').trim_end_matches('/');
        if normalized != format!("usr/{name}") {
            continue;
        }
        plan.insert_entry(PlanEntry {
            source: source.to_path_buf(),
            target,
            host_path: None,
            package: None,
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: metadata.permissions().mode() & 0o7777,
            kind: PlanEntryKind::Symlink {
                target: link_text.to_string(),
            },
            origin: PlanEntryOrigin::Host,
        })?;
    }
    Ok(())
}

pub(super) fn canonical_usrmerge_target(target: String) -> String {
    for (alias, canonical) in [
        ("/bin/", "/usr/bin/"),
        ("/sbin/", "/usr/sbin/"),
        ("/lib/", "/usr/lib/"),
        ("/lib64/", "/usr/lib64/"),
    ] {
        if let Some(rest) = target.strip_prefix(alias) {
            return format!("{canonical}{rest}");
        }
    }
    target
}
