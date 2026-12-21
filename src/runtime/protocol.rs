//! Structured launcher configuration shared by Portalis and pstratum.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const PROTOCOL: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PstratumConfig {
    pub protocol: u32,
    pub root: String,
    pub target: String,
}

/// Returns the stable directory key for one store root under `/run/portalis/views`.
pub fn store_view_key(store_root: &Path) -> String {
    let name = store_root
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("store");
    let sanitized: String = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '@') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() || sanitized == "." || sanitized == ".." {
        "store".to_string()
    } else {
        sanitized
    }
}

/// Host-visible base used by the systemd BindPaths integration.
pub fn logical_view_base() -> &'static str {
    "/run/portalis/views"
}

/// View base for this process, respecting PORTALIS_ROOT for isolated tests.
fn root_override() -> Option<std::ffi::OsString> {
    let real_uid = unsafe { libc::getuid() };
    let effective_uid = unsafe { libc::geteuid() };
    if effective_uid != real_uid && real_uid != 0 {
        return None;
    }
    std::env::var_os("PORTALIS_ROOT").filter(|root| !root.is_empty())
}

pub fn view_base() -> PathBuf {
    match root_override() {
        Some(root) => PathBuf::from(root).join("run/portalis/views"),
        None => PathBuf::from(logical_view_base()),
    }
}

pub fn store_view_dir(store_root: &Path) -> PathBuf {
    view_base().join(store_view_key(store_root))
}
