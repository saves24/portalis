//! Scope detection, constructors and scope predicates.

use super::model::{Paths, Scope};
use anyhow::{bail, Result};
use std::path::{Path, PathBuf};

pub(super) fn is_root() -> bool {
    unsafe { libc::getuid() == 0 && libc::geteuid() == 0 }
}

/// User-scope locations under a single user root, `$HOME/.portalis`.
fn user_scoped(home: &Path) -> Paths {
    let user_data_root = home.join(".portalis");
    Paths {
        root: home.to_path_buf(),
        config_root: home.to_path_buf(),
        scope: Scope::User,
        user_data_root: Some(user_data_root.clone()),
        user_config_root: Some(user_data_root.join("config")),
        user_bin_root: Some(home.join(".local/bin")),
        user_state_root: Some(user_data_root.join("state")),
    }
}

impl Paths {
    /// Selects system scope for root and user scope for an unprivileged caller.
    pub fn detect() -> Result<Self> {
        if std::env::var_os("PORTALIS_ROOT").is_some() {
            let root = root_from(std::env::var_os("PORTALIS_ROOT"));
            return Ok(Self::system_at(root));
        }
        if is_root() {
            return Ok(Self::system_at(PathBuf::from("/")));
        }
        let home = std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| anyhow::anyhow!("HOME is not set; cannot determine the user scope"))?;
        if !home.is_absolute() {
            bail!("HOME must be an absolute path");
        }
        Ok(user_scoped(&home))
    }

    /// Selects user scope from HOME, regardless of uid.
    pub fn detect_user() -> Result<Self> {
        let home = std::env::var_os("HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| anyhow::anyhow!("HOME is not set; cannot determine the user scope"))?;
        if !home.is_absolute() {
            bail!("HOME must be an absolute path");
        }
        Ok(user_scoped(&home))
    }

    /// Selects system scope, honouring PORTALIS_ROOT and requiring root otherwise.
    pub fn detect_system() -> Result<Self> {
        if std::env::var_os("PORTALIS_ROOT").is_some() {
            let root = root_from(std::env::var_os("PORTALIS_ROOT"));
            return Ok(Self::system_at(root));
        }
        if !is_root() {
            bail!("system scope requires root privileges; run with sudo");
        }
        Ok(Self::system_at(PathBuf::from("/")))
    }



    pub fn new() -> Self {
        Self::detect().expect("determining Portalis scope")
    }

    pub(super) fn system_at(root: PathBuf) -> Self {
        Self {
            config_root: root.clone(),
            root,
            scope: Scope::System,
            user_data_root: None,
            user_config_root: None,
            user_bin_root: None,
            user_state_root: None,
        }
    }

    /// Builds a path set rooted at `root`, used for alternate roots and sandboxes.
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self::system_at(root.into())
    }

    pub fn scope(&self) -> Scope {
        self.scope
    }

    pub fn is_user(&self) -> bool {
        self.scope == Scope::User
    }

    /// True in system scope; host integration (sysusers, tmpfiles,
    /// /etc sync) only runs there.
    pub(crate) fn allows_host_integration(&self) -> bool {
        self.scope == Scope::System
    }

    /// True in system scope; host services (journald, units) only run there.
    pub(crate) fn allows_host_services(&self) -> bool {
        self.scope == Scope::System
    }

    /// True in system scope; package lifecycle hooks/triggers only run there.
    pub(crate) fn allows_lifecycle_hooks(&self) -> bool {
        self.scope == Scope::System
    }

    /// True in system scope; privileged files (setuid binaries, store
    /// staging) are only writable there.
    pub(crate) fn allows_privileged_files(&self) -> bool {
        self.scope == Scope::System
    }
}

/// Root used by every path. An empty setting means the real root, not the
/// working directory.
pub(super) fn root_from(value: Option<std::ffi::OsString>) -> PathBuf {
    value
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("/"))
}
