//! Core types describing a Portalis path set.

use std::path::PathBuf;

/// The privilege scope selected from the invoking identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    System,
    User,
}

/// All filesystem locations used by Portalis.
#[derive(Clone, Debug)]
pub struct Paths {
    pub root: PathBuf,
    pub(super) config_root: PathBuf,
    pub(super) scope: Scope,
    pub(super) user_data_root: Option<PathBuf>,
    pub(super) user_config_root: Option<PathBuf>,
    pub(super) user_bin_root: Option<PathBuf>,
    pub(super) user_state_root: Option<PathBuf>,
}

impl Default for Paths {
    fn default() -> Self {
        Self::new()
    }
}
