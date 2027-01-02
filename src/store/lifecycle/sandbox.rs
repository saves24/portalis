//! Lifecycle sandbox construction and command execution.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Instant;

use super::host::{SandboxHost, HOST_TOOLS_BIN, SHIMS_MOUNT};
use super::ownership::{host_perl_directories, interpreter_path};
use super::reconcile::{add_host_tool_link, ensure_real_dir};
use super::runtime_available;
use super::types::*;

pub(super) struct Sandbox {
    pub(super) _work: tempfile::TempDir,
    pub(super) stage_root: PathBuf,
    pub(super) package_name: String,
    pub(super) shims: PathBuf,
    pub(super) runlog: PathBuf,
    pub(super) scripts: PathBuf,
    pub(super) script_counter: usize,
    pub(super) trigger_ms: u128,
    pub(super) temporary_links: Vec<PathBuf>,
    pub(super) temporary_dirs: Vec<PathBuf>,
    pub(super) temporary_files: Vec<PathBuf>,
    pub(super) unshare: Option<PathBuf>,
    pub(super) debconf_package: Option<String>,
    pub(super) debconf_templates: Option<String>,
    pub(super) host: SandboxHost,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        self.cleanup_temporary_links();
    }
}

mod methods;
