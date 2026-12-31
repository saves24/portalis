//! Safe extraction of the `newc` cpio stream inside an RPM payload.
//!
//! Member paths and modes are untrusted. Extract below a private root without
//! following package-created symlinks.

mod extract;
mod links;
mod metadata;
pub(crate) use extract::*;
pub(crate) use metadata::{apply_metadata, host_group_exists, host_user_exists, resolve_owner};

const HEADER: usize = 110;
const MAX_MEMBERS: usize = 1_000_000;

/// File metadata from an RPM header used by the stripped cpio payload format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RpmPayloadFile {
    pub(crate) path: String,
    pub(crate) mode: u32,
    pub(crate) size: u64,
    pub(crate) mtime: u32,
    pub(crate) link_target: Option<String>,
    pub(crate) device: u32,
    pub(crate) inode: u32,
    pub(crate) user: String,
    pub(crate) group: String,
}

