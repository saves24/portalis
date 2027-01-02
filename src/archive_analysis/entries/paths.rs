//! Archive path normalization helpers.

use anyhow::{bail, Result};
use std::path::{Component, Path};

pub(crate) fn logical(rel: &str) -> String {
    format!("/{}", rel.trim_start_matches('/'))
}

pub(crate) fn relative(logical: &str) -> &str {
    logical.trim_start_matches('/')
}

pub(crate) fn clean_target(value: &str) -> Result<String> {
    if !value.starts_with('/') {
        bail!("archive target path is not absolute: {value}");
    }
    let path = Path::new(value);
    let mut depth = 0usize;
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir | Component::Prefix(_) => {
                bail!("archive target path climbs or repeats its root: {value}");
            }
        }
    }
    if depth == 0 {
        bail!("archive target path has no filesystem entry: {value}");
    }
    Ok(value.to_string())
}
