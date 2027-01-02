use anyhow::{bail, Result};
use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

#[derive(Debug)]
pub(crate) enum LinkPart {
    Normal(OsString),
    Parent,
}

pub(crate) fn link_parts(path: &Path) -> Result<VecDeque<LinkPart>> {
    let mut parts = VecDeque::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => parts.push_back(LinkPart::Normal(name.to_os_string())),
            Component::ParentDir => parts.push_back(LinkPart::Parent),
            Component::CurDir | Component::RootDir => {}
            Component::Prefix(_) => {
                bail!(
                    "link target has an unsupported component: {}",
                    path.display()
                )
            }
        }
    }
    Ok(parts)
}

pub(super) fn lexical_link_path(
    root: &Path,
    parts: &VecDeque<LinkPart>,
    absolute: bool,
) -> Result<PathBuf> {
    let mut path = root.to_path_buf();
    for part in parts {
        match part {
            LinkPart::Normal(name) => path.push(name),
            LinkPart::Parent => {
                if path == root {
                    if !absolute {
                        bail!("link target climbs out of {}", root.display());
                    }
                } else {
                    path.pop();
                }
            }
        }
    }
    Ok(path)
}

pub(crate) fn absolute_target(target: &str) -> Option<String> {
    let mut parts = Vec::new();
    for component in Path::new(target).components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => parts.push(name.to_string_lossy()),
            Component::ParentDir => {
                parts.pop()?;
            }
            _ => return None,
        }
    }
    Some(format!("/{}", parts.join("/")))
}

pub(crate) fn normalize(path: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for component in Path::new(path).components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => parts.push(name.to_string_lossy().to_string()),
            Component::ParentDir => {
                parts.pop();
            }
            Component::Prefix(_) => {}
        }
    }
    parts.join("/")
}
