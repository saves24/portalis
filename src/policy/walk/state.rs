use anyhow::{bail, Context, Result};
use std::collections::VecDeque;
use std::ffi::{CString, OsString};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use super::super::targets::is_forbidden_package_path;
use super::super::trust::{
    check_component_trust, check_store_boundary, trusted_directory, ComponentTrust,
};
use super::fd::{
    is_directory, is_symlink, open_directory, open_directory_at, read_link_at, stat_at, stat_fd,
};
use super::path::{lexical_link_path, link_parts, LinkPart};

struct LinkFrame {
    name: OsString,
    dir: Option<OwnedFd>,
}

fn current_fd(root: RawFd, frames: &[LinkFrame]) -> Option<RawFd> {
    match frames.last() {
        Some(frame) => frame.dir.as_ref().map(AsRawFd::as_raw_fd),
        None => Some(root),
    }
}

fn frame_path(root: &Path, frames: &[LinkFrame], name: &OsString) -> PathBuf {
    let mut path = root.to_path_buf();
    for frame in frames {
        path.push(&frame.name);
    }
    path.push(name);
    path
}

fn resolved_path(root: &Path, frames: &[LinkFrame]) -> PathBuf {
    let mut path = root.to_path_buf();
    for frame in frames {
        path.push(&frame.name);
    }
    path
}

/// The state of one link-target walk.
pub(crate) struct LinkWalk {
    root: PathBuf,
    root_fd: OwnedFd,
    root_is_absolute: bool,
    frames: Vec<LinkFrame>,
    pending: VecDeque<LinkPart>,
    expansions: usize,
    owner: u32,
}

impl LinkWalk {
    /// The path the remaining components name, before any link is followed.
    pub(crate) fn lexical_target(&self) -> Result<PathBuf> {
        lexical_link_path(&self.root, &self.pending, self.root_is_absolute)
    }
}

pub(crate) fn resolve_target_root(
    target_root: &Path,
    target_path: &Path,
    live_path: &str,
) -> Result<LinkWalk> {
    let target_root = std::fs::canonicalize(target_root)
        .with_context(|| format!("resolving {}", target_root.display()))?;
    let absolute = target_path.is_absolute();
    let under_target_root = absolute && target_path.starts_with(&target_root);
    let (root, root_fd) = if absolute && !under_target_root {
        (PathBuf::from("/"), open_directory(Path::new("/"))?)
    } else {
        let fd = open_directory(&target_root)?;
        (target_root.clone(), fd)
    };
    let root_is_absolute = root == Path::new("/");
    let root_meta = stat_fd(root_fd.as_raw_fd())?;
    let owner = root_meta.st_uid;
    trusted_directory(&root_meta, &root, owner)?;

    let mut pending = VecDeque::new();
    if absolute {
        let parts_path = if under_target_root {
            target_path
                .strip_prefix(&target_root)
                .unwrap_or(target_path)
        } else {
            target_path
        };
        pending.extend(link_parts(parts_path)?);
    } else {
        let live = if Path::new(live_path).is_absolute() {
            PathBuf::from(live_path)
        } else {
            target_root.join(live_path)
        };
        let relative_live = live.strip_prefix(&target_root).unwrap_or(&live);
        let live_parent = relative_live.parent().unwrap_or(Path::new(""));
        for component in live_parent.components() {
            match component {
                Component::Normal(name) => pending.push_back(LinkPart::Normal(name.to_os_string())),
                Component::CurDir | Component::RootDir => {}
                Component::ParentDir => bail!("live path climbs out of its root: {live_path}"),
                Component::Prefix(_) => {
                    bail!("live path has an unsupported component: {live_path}")
                }
            }
        }
        pending.extend(link_parts(target_path)?);
    }

    Ok(LinkWalk {
        root,
        root_fd,
        root_is_absolute,
        frames: Vec::new(),
        pending,
        expansions: 0,
        owner,
    })
}

pub(crate) fn walk_target_components(walk: &mut LinkWalk) -> Result<()> {
    while let Some(part) = walk.pending.pop_front() {
        match part {
            LinkPart::Parent => {
                if walk.frames.pop().is_none() && !walk.root_is_absolute {
                    bail!("link target climbs out of {}", walk.root.display());
                }
            }
            LinkPart::Normal(name) => {
                let name_c = CString::new(name.as_bytes())?;
                let Some(dir) = current_fd(walk.root_fd.as_raw_fd(), &walk.frames) else {
                    walk.frames.push(LinkFrame { name, dir: None });
                    continue;
                };
                let stat = match stat_at(dir, &name_c) {
                    Ok(stat) => stat,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        walk.frames.push(LinkFrame { name, dir: None });
                        continue;
                    }
                    Err(error) => return Err(error).with_context(|| "reading a link component"),
                };
                let path = frame_path(&walk.root, &walk.frames, &name);
                if is_symlink(&stat) {
                    check_component_trust(ComponentTrust::Link, &stat, &path, walk.owner)?;
                    expand_symlink_frames(walk, dir, &name_c, &path)?;
                } else if is_directory(&stat) {
                    check_component_trust(ComponentTrust::Directory, &stat, &path, walk.owner)?;
                    let next_dir = open_directory_at(dir, &name_c)?;
                    walk.frames.push(LinkFrame {
                        name,
                        dir: Some(next_dir),
                    });
                } else {
                    if !walk.pending.is_empty() {
                        bail!(
                            "link target passes through a non-directory: {}",
                            path.display()
                        );
                    }
                    check_component_trust(ComponentTrust::Final, &stat, &path, walk.owner)?;
                    walk.frames.push(LinkFrame { name, dir: None });
                }
            }
        }
    }
    Ok(())
}

fn expand_symlink_frames(
    walk: &mut LinkWalk,
    dir: RawFd,
    name_c: &CString,
    path: &Path,
) -> Result<()> {
    walk.expansions += 1;
    if walk.expansions > 40 {
        bail!("link target expands through more than 40 links");
    }
    let next = read_link_at(dir, name_c)?;
    if next.as_os_str().is_empty() {
        bail!("link target contains an empty link: {}", path.display());
    }
    let next_absolute = next.is_absolute();
    let next_parts = link_parts(&next)?;
    if next_absolute {
        walk.root = PathBuf::from("/");
        walk.root_fd = open_directory(&walk.root)?;
        let meta = stat_fd(walk.root_fd.as_raw_fd())?;
        walk.owner = meta.st_uid;
        trusted_directory(&meta, &walk.root, walk.owner)?;
        walk.frames.clear();
        walk.root_is_absolute = true;
    }
    for next in next_parts.into_iter().rev() {
        walk.pending.push_front(next);
    }
    Ok(())
}

pub(crate) fn finish_target_validation(
    walk: &LinkWalk,
    target_root: &Path,
    store: Option<&Path>,
    store_root: Option<&Path>,
    require_own_store: bool,
    package: Option<&str>,
) -> Result<()> {
    let resolved = resolved_path(&walk.root, &walk.frames);
    if resolved == Path::new("/") {
        bail!("link target points at the live root");
    }
    let relative = resolved.strip_prefix(target_root).unwrap_or(&resolved);
    let text = format!("/{}", relative.display())
        .trim_end_matches('/')
        .to_string();
    let text = text.as_str();
    let _ = package;
    let inside_own_store = store
        .map(|path| resolved.starts_with(path))
        .unwrap_or(false);
    if !inside_own_store && is_forbidden_package_path(text) {
        bail!(
            "link target points at a host-sensitive path: {}",
            resolved.display()
        );
    }
    check_store_boundary(&resolved, store, store_root, require_own_store)?;
    Ok(())
}
