//! Path checks: the parts of a path, and links that stay inside a root.
use anyhow::{bail, Context, Result};
use std::path::Path;

use crate::relpath::RelPath;
use crate::util::sandbox::BUILD_ROOT;

/// Splits a relative member path, refusing anything that could leave the tree.
pub(crate) fn safe_parts(path: &str) -> Result<Vec<String>> {
    let rel = RelPath::parse(path)?;
    Ok(rel.components().map(str::to_string).collect())
}

/// Splits a member path written from the filesystem root (`/usr/...`) into
/// relative parts, refusing anything that could leave the tree.
pub(crate) fn absolute_parts(path: &str) -> Result<Vec<String>> {
    if path.contains('\0') {
        bail!("member path contains NUL: {path:?}");
    }
    let Some(rest) = path.strip_prefix('/') else {
        bail!("member path is not absolute: {path:?}");
    };
    if rest.is_empty() {
        bail!("member path has no usable path: {path:?}");
    }
    let parts = safe_parts(rest)?;
    if parts.is_empty() {
        bail!("member path has no usable path: {path:?}");
    }
    Ok(parts)
}

/// Rejects a relative link target with more `..` components than the member depth.
pub(crate) fn ensure_link_stays_inside(path: &str, target: &str) -> Result<()> {
    if target.starts_with('/') {
        return Ok(());
    }
    // depth of the directory that holds the link, counted from normalized components
    let mut budget = safe_parts(path)?.len() as isize - 1;
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                budget -= 1;
                if budget < 0 {
                    bail!("archive member {path:?} links outside the tree: {target:?}");
                }
            }
            _ => budget += 1,
        }
    }
    Ok(())
}

/// Walks a finished tree and refuses a symlink whose target leaves it. An
/// absolute target is refused unless `allow_absolute` is set.
pub(crate) fn validate_tree_links(root: &Path, allow_absolute: bool) -> Result<()> {
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .follow_root_links(false)
    {
        let entry = entry?;
        if !entry.file_type().is_symlink() {
            continue;
        }
        resolve_within(root, entry.path(), allow_absolute)?;
    }
    Ok(())
}

/// One step of a resolved path: a name, or a `..`/`.` that acts on the result
/// reached up to this point. Holds its own copy of the name.
enum Part {
    Normal(std::ffi::OsString),
    Parent,
    Cur,
}

fn parts_of(path: &Path) -> Result<Vec<Part>> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::Normal(name) => parts.push(Part::Normal(name.to_os_string())),
            std::path::Component::ParentDir => parts.push(Part::Parent),
            std::path::Component::CurDir => parts.push(Part::Cur),
            // an absolute target starts at the tree root, which is where the
            // walk already starts
            std::path::Component::RootDir => {}
            other => bail!("path holds an unsupported component: {other:?}"),
        }
    }
    Ok(parts)
}



pub(crate) fn close_absolute_links_at(root: &Path, target_root: &Path) -> Result<usize> {
    let stage_root = format!("{BUILD_ROOT}/stage");
    let mut rewritten = 0usize;
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .follow_root_links(false)
    {
        let entry = entry?;
        if !entry.file_type().is_symlink() {
            continue;
        }
        let link = entry.path();
        let target = std::fs::read_link(link)?;
        if !target.is_absolute() {
            continue;
        }
        let rest = if let Ok(relative) = target.strip_prefix(root) {
            relative.to_path_buf()
        } else if let Ok(relative) = target.strip_prefix(stage_root.as_str()) {
            relative.to_path_buf()
        } else {
            match target.strip_prefix("/") {
                Ok(rest) => rest.to_path_buf(),
                Err(_) => bail!(
                    "symlink has a target that is not a plain path: {} -> {}",
                    link.display(),
                    target.display()
                ),
            }
        };
        let rest = match resolve_inside(root, &rest) {
            Some(resolved) => resolved,
            None => {
                // An absolute link names the live root; it is kept as the archive
                // wrote it, and only then is the host-side policy applied.
                crate::policy::validate_link_target(
                    target_root,
                    "",
                    &target.to_string_lossy(),
                    None,
                    None,
                )?;
                continue;
            }
        };
        let parent = link.strip_prefix(root)?.parent().unwrap_or(Path::new(""));
        let relative = relative_target(parent, &rest)?;
        std::fs::remove_file(link)?;
        std::os::unix::fs::symlink(&relative, link)?;
        rewritten += 1;
    }
    Ok(rewritten)
}

/// Resolves `rel` below `root`, expanding intermediate symlinks in place, and
/// returns the resolved path relative to `root`. Returns `None` when the walk
/// ends at something that does not exist or climbs out of the tree.
fn resolve_inside(root: &Path, rel: &Path) -> Option<std::path::PathBuf> {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    const MAX_LINK_DEPTH: usize = 40;
    let mut pending: VecDeque<OsString> = rel
        .components()
        .map(|component| component.as_os_str().to_os_string())
        .collect();
    let mut resolved: Vec<OsString> = Vec::new();
    let mut expansions = 0usize;
    while let Some(component) = pending.pop_front() {
        if component == ".." {
            resolved.pop()?;
        } else if component == "." {
            continue;
        } else if component == "/" {
            resolved.clear();
        } else {
            resolved.push(component);
            let candidate = root.join(resolved.iter().collect::<std::path::PathBuf>());
            let meta = std::fs::symlink_metadata(&candidate).ok()?;
            if meta.file_type().is_symlink() {
                expansions += 1;
                if expansions > MAX_LINK_DEPTH {
                    return None;
                }
                let target = std::fs::read_link(&candidate).ok()?;
                resolved.pop();
                if target.is_absolute() {
                    resolved.clear();
                }
                for part in target
                    .components()
                    .map(|part| part.as_os_str().to_os_string())
                    .rev()
                {
                    pending.push_front(part);
                }
            }
        }
    }
    let final_path = root.join(resolved.iter().collect::<std::path::PathBuf>());
    match std::fs::symlink_metadata(&final_path) {
        Ok(_) => Some(resolved.iter().collect()),
        Err(_) => None,
    }
}

/// The path that reaches `to` from the directory `from`, both relative to the
/// tree root.
fn relative_target(from: &Path, to: &Path) -> Result<std::path::PathBuf> {
    use std::path::Component;
    let parts = |path: &Path| -> Result<Vec<std::ffi::OsString>> {
        let mut out = Vec::new();
        for part in path.components() {
            match part {
                Component::Normal(name) => out.push(name.to_os_string()),
                Component::ParentDir => {
                    if out.pop().is_none() {
                        bail!("path climbs out of the tree: {}", path.display());
                    }
                }
                Component::CurDir | Component::RootDir => {}
                _ => bail!("path has an unsupported component: {}", path.display()),
            }
        }
        Ok(out)
    };
    let here = parts(from)?;
    let there = parts(to)?;
    let common = here
        .iter()
        .zip(&there)
        .take_while(|(left, right)| left == right)
        .count();
    let mut out = std::path::PathBuf::new();
    for _ in common..here.len() {
        out.push("..");
    }
    for part in &there[common..] {
        out.push(part);
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    Ok(out)
}

/// Resolves a symlink and refuses a target that leaves `root`: every component
/// is walked in order, an intermediate symlink is expanded in place, and a
/// `..` that steps above the root ends the walk.
pub(super) fn resolve_within(root: &Path, link: &Path, allow_absolute: bool) -> Result<()> {
    const MAX_LINK_DEPTH: usize = 40;
    let relative = link
        .strip_prefix(root)
        .with_context(|| format!("symlink outside the tree: {}", link.display()))?;
    let target = std::fs::read_link(link)?;
    let mut absolute = target.is_absolute();
    let mut pending: std::collections::VecDeque<Part> = std::collections::VecDeque::new();
    if target.is_absolute() {
        if !allow_absolute {
            bail!(
                "archive symlink has an absolute target: {} -> {}",
                link.display(),
                target.display()
            );
        }
        absolute = true;
        // an absolute target is read from the installed root, which is this tree
        for part in parts_of(&target)? {
            pending.push_back(part);
        }
    } else {
        for part in parts_of(relative.parent().unwrap_or(Path::new("")))? {
            pending.push_back(part);
        }
        for part in parts_of(&target)? {
            pending.push_back(part);
        }
    }

    let mut resolved: Vec<std::ffi::OsString> = Vec::new();
    let mut expansions = 0usize;
    while let Some(part) = pending.pop_front() {
        match part {
            Part::Cur => {}
            Part::Parent => {
                if resolved.pop().is_none() {
                    bail!(
                        "archive symlink escapes the tree: {} -> {}",
                        link.display(),
                        target.display()
                    );
                }
            }
            Part::Normal(name) => {
                let mut candidate = root.to_path_buf();
                for part in &resolved {
                    candidate.push(part);
                }
                candidate.push(&name);
                let is_link = match std::fs::symlink_metadata(&candidate) {
                    Ok(meta) => meta.file_type().is_symlink(),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("reading {}", candidate.display()))
                    }
                };
                if !is_link {
                    resolved.push(name);
                    continue;
                }
                expansions += 1;
                if expansions > MAX_LINK_DEPTH {
                    bail!(
                        "archive symlink chain is longer than {MAX_LINK_DEPTH} (the link may be a cycle): {}",
                        link.display()
                    );
                }
                let inner = std::fs::read_link(&candidate)?;
                if inner.is_absolute() {
                    if !allow_absolute {
                        bail!(
                            "archive symlink has an absolute target: {} -> {}",
                            candidate.display(),
                            inner.display()
                        );
                    }
                    resolved.clear();
                    absolute = true;
                }
                for part in parts_of(&inner)?.into_iter().rev() {
                    pending.push_front(part);
                }
            }
        }
    }
    if absolute {
        let mut resolved_path = std::path::PathBuf::from("/");
        for part in &resolved {
            resolved_path.push(part);
        }
        crate::policy::validate_package_absolute_target(
            &link.strip_prefix(root)?.to_string_lossy(),
            &resolved_path.to_string_lossy(),
        )?;
    }
    Ok(())
}
