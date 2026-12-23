use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

/// File extensions and defaults that define the on-disk contract.
pub const CONFIG_NAME: &str = "config.port";
pub const DEFAULT_PREFIX: &str = "/usr";
pub const DEFAULT_BUILD_SYSTEM: &str = "autotools";
/// Absolute location of the configuration directory, for callers that have no
/// `Paths` (the build sandbox masks it).
pub const ETC_DIR: &str = "/etc/portalis";
/// Store directory on the live system.
pub const STORE_PATH: &str = "/portalis/store";
/// Root of every persistent file Portalis owns.
pub const VAR_ROOT: &str = "/portalis";
pub const DB_DIR: &str = "/portalis/db";
pub const STATE_DIR: &str = "/portalis/db/state";
pub const BACKUP_DIR: &str = "/portalis/archive/configs";
pub const STORES_DIR: &str = "/portalis/stores";
pub const ARCHIVE_DIR: &str = "/portalis/archive";
pub const ARCHIVE_SOFTWARE_DIR: &str = "/portalis/archive/software";
pub const ARCHIVE_CONFIGS_DIR: &str = "/portalis/archive/configs";
pub const ARCHIVE_STORES_DIR: &str = "/portalis/archive/stores";
pub const RUNTIME_DIR: &str = "/portalis/runtime";
pub const RUNTIME_PSTRATUM: &str = "/portalis/runtime/pstratum";
pub const RUNTIME_PSTRATUM_VERSION: &str = "/portalis/runtime/pstratum.version";
pub const RUNTIME_PSTRATUM_SOURCE: &str = "/usr/lib/portalis/pstratum";
pub const HOST_DEPS_DIR: &str = "/portalis/db/host-deps";
pub const RECOVERY_DIR: &str = "/portalis/db/state/recovery";
pub const BUILDS_DIR: &str = "/portalis/db/builds";
/// Persistent metadata for Application Groups (snapshots, group /var).
pub const APPGROUPS_DIR: &str = "/portalis/app_groups";
/// Volatile per-group runtime state (socket, state file, broker namespace data).
pub const GROUP_RUNTIME_DIR: &str = "/run/portalis-groups";
/// Group launcher scripts installed beside the store launchers.
pub const GROUP_LAUNCHER_ROOT: &str = "/usr/local/lib/portalis/group-launchers";
pub const STORE_ETC_DIR: &str = "/portalis/db/store-etc";
/// Prefix of operation journal files kept below [`RECOVERY_DIR`].
pub const OPERATION_JOURNAL_PREFIX: &str = "operation-journal-";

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
    config_root: PathBuf,
    scope: Scope,
    user_data_root: Option<PathBuf>,
    user_config_root: Option<PathBuf>,
    user_bin_root: Option<PathBuf>,
    user_state_root: Option<PathBuf>,
}

impl Default for Paths {
    fn default() -> Self {
        Self::new()
    }
}

fn is_root() -> bool {
    unsafe { libc::getuid() == 0 && libc::geteuid() == 0 }
}

fn ensure_directory(path: &Path) -> Result<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!("refusing to traverse symlink {}", current.display())
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => bail!("{} is not a directory", current.display()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::create_dir(&current) {
                    Ok(()) => {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(
                            &current,
                            std::fs::Permissions::from_mode(0o755),
                        )
                        .with_context(|| format!("securing {}", current.display()))?;
                    }
                    Err(create) if create.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(create) => {
                        return Err(create)
                            .with_context(|| format!("creating {}", current.display()));
                    }
                }
                let meta = std::fs::symlink_metadata(&current)
                    .with_context(|| format!("reading {}", current.display()))?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    bail!("{} is not a directory", current.display());
                }
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", current.display()));
            }
        }
    }
    Ok(())
}

fn close_directory(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    directory
        .set_permissions(std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("closing {}", path.display()))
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

    /// Builds the user-scope path set for an explicit home directory.
    pub(crate) fn user_with_home(home: impl Into<PathBuf>) -> Self {
        user_scoped(&home.into())
    }

    pub fn new() -> Self {
        Self::detect().unwrap_or_else(|_| Self::system_at(PathBuf::from("/")))
    }

    fn system_at(root: PathBuf) -> Self {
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

    /// Builds a path set rooted at `root`, used by tests and sandboxes.
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self::system_at(root.into())
    }

    pub fn scope(&self) -> Scope {
        self.scope
    }

    pub fn is_user(&self) -> bool {
        self.scope == Scope::User
    }

    /// Reads policy, trusted keys and the signing key from `root`.
    pub fn with_config_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config_root = root.into();
        self
    }

    pub(crate) fn config_etc(&self) -> PathBuf {
        if self.is_user() {
            return self.user_config_root.clone().expect("user config root");
        }
        if self.config_root == Path::new("/") {
            PathBuf::from(ETC_DIR)
        } else {
            self.config_root.join(ETC_DIR.trim_start_matches('/'))
        }
    }

    /// Prepends the configured root to an absolute path inside it.
    pub fn under_path(&self, p: &std::path::Path) -> PathBuf {
        if self.is_user() {
            let text = p.to_string_lossy();
            if text == VAR_ROOT {
                return self.user_data_root.clone().expect("user data root");
            }
            if text == STATE_DIR {
                return self.user_state_root.clone().expect("user state root");
            }
            if let Some(rest) = text.strip_prefix("/portalis/db/state/") {
                return self
                    .user_state_root
                    .clone()
                    .expect("user state root")
                    .join(rest);
            }
            if let Some(rest) = text.strip_prefix("/portalis/") {
                return self.user_data_root.clone().expect("user data root").join(rest);
            }
            if text == ETC_DIR {
                return self.user_config_root.clone().expect("user config root");
            }
            if let Some(rest) = text.strip_prefix("/etc/portalis/") {
                return self.user_config_root.clone().expect("user config root").join(rest);
            }
            for root in [
                "/usr/local/bin",
                "/usr/bin",
                "/bin",
                "/usr/local/sbin",
                "/usr/sbin",
                "/sbin",
                "/usr/games",
            ] {
                if text == root {
                    return self.user_bin_root.clone().expect("user bin root");
                }
                let prefix = format!("{root}/");
                if let Some(rest) = text.strip_prefix(&prefix) {
                    return self.user_bin_root.clone().expect("user bin root").join(rest);
                }
            }
            if text == GROUP_LAUNCHER_ROOT {
                return self
                    .user_data_root
                    .clone()
                    .expect("user data root")
                    .join("lib")
                    .join("portalis")
                    .join("group-launchers");
            }
            if let Some(rest) = text.strip_prefix("/usr/local/lib/portalis/group-launchers/") {
                return self
                    .user_data_root
                    .clone()
                    .expect("user data root")
                    .join("lib")
                    .join("portalis")
                    .join("group-launchers")
                    .join(rest);
            }
            if text == "/usr/local/lib/portalis/launchers" {
                return self
                    .user_data_root
                    .clone()
                    .expect("user data root")
                    .join("lib")
                    .join("portalis")
                    .join("launchers");
            }
            if let Some(rest) = text.strip_prefix("/usr/local/lib/portalis/launchers/") {
                return self
                    .user_data_root
                    .clone()
                    .expect("user data root")
                    .join("lib")
                    .join("portalis")
                    .join("launchers")
                    .join(rest);
            }
            if text == GROUP_RUNTIME_DIR {
                return self.user_state_root.clone().expect("user state root").join("groups");
            }
            if let Some(rest) = text.strip_prefix("/run/portalis-groups/") {
                return self
                    .user_state_root
                    .clone()
                    .expect("user state root")
                    .join("groups")
                    .join(rest);
            }
            if text == "/" {
                return self.root.clone();
            }
            return self.root.join(text.trim_start_matches('/'));
        }
        if self.root == Path::new("/") {
            p.to_path_buf()
        } else {
            let relative = p.strip_prefix(Path::new("/")).unwrap_or(p);
            self.root.join(relative)
        }
    }

    /// Maps a concrete scope path back to its logical package path.
    pub fn logical_path(&self, actual: &Path) -> String {
        if self.is_user() {
            if let Some(root) = &self.user_state_root {
                if let Ok(rest) = actual.strip_prefix(root) {
                    return format!("/portalis/db/state/{}", rest.to_string_lossy());
                }
            }
            if let Some(root) = &self.user_config_root {
                if let Ok(rest) = actual.strip_prefix(root) {
                    return format!("/etc/portalis/{}", rest.to_string_lossy());
                }
            }
            if let Some(root) = &self.user_bin_root {
                if let Ok(rest) = actual.strip_prefix(root) {
                    return format!("/usr/local/bin/{}", rest.to_string_lossy());
                }
            }
            // Launcher paths mapped by under_path live under
            // user_root/lib/portalis; invert them back before the generic
            // user_data_root -> /portalis mapping.
            if let Some(root) = &self.user_data_root {
                let launcher_root = root.join("lib").join("portalis");
                if let Ok(rest) = actual.strip_prefix(&launcher_root) {
                    return format!("/usr/local/lib/portalis/{}", rest.to_string_lossy());
                }
            }
            if let Some(root) = &self.user_data_root {
                if let Ok(rest) = actual.strip_prefix(root) {
                    return format!("/portalis/{}", rest.to_string_lossy());
                }
            }
        }
        if self.root == Path::new("/") {
            return actual.to_string_lossy().to_string();
        }
        let relative = actual.strip_prefix(&self.root).unwrap_or(actual);
        format!("/{}", relative.to_string_lossy())
    }

    pub fn display_root(&self) -> &Path {
        if self.is_user() {
            self.user_data_root.as_deref().expect("user data root")
        } else {
            &self.root
        }
    }

    /// Parent expected by pstratum as PORTALIS_ROOT.
    pub fn pstratum_root_override(&self) -> Option<PathBuf> {
        if !self.is_user() {
            return None;
        }
        self.user_data_root
            .as_ref()
            .and_then(|root| root.parent())
            .map(Path::to_path_buf)
    }

    pub fn validate(&self) -> Result<()> {
        if !self.root.is_absolute() {
            bail!("PORTALIS_ROOT must be an absolute path");
        }
        if !self.config_root.is_absolute() {
            bail!("the Portalis configuration root must be an absolute path");
        }
        if self.root.to_str().is_none() {
            bail!("PORTALIS_ROOT must be a UTF-8 path");
        }
        if self.config_root.to_str().is_none() {
            bail!("the Portalis configuration root must be a UTF-8 path");
        }
        Ok(())
    }

    fn under(&self, p: &str) -> PathBuf {
        self.under_path(Path::new(p))
    }

    pub fn etc(&self) -> PathBuf {
        self.under(ETC_DIR)
    }

    pub fn state_dir(&self) -> PathBuf {
        self.under(STATE_DIR)
    }

    pub fn journals_dir(&self) -> PathBuf {
        self.under(RECOVERY_DIR)
    }

    pub fn data_root(&self) -> PathBuf {
        self.under(VAR_ROOT)
    }

    pub fn archive_root(&self) -> PathBuf {
        self.under(ARCHIVE_DIR)
    }

    pub fn archive_software(&self) -> PathBuf {
        self.under(ARCHIVE_SOFTWARE_DIR)
    }

    pub fn archive_configs(&self) -> PathBuf {
        self.under(ARCHIVE_CONFIGS_DIR)
    }

    pub fn archive_stores(&self) -> PathBuf {
        self.under(ARCHIVE_STORES_DIR)
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.under(RUNTIME_DIR)
    }

    pub fn pstratum(&self) -> PathBuf {
        self.under(RUNTIME_PSTRATUM)
    }

    pub fn pstratum_version(&self) -> PathBuf {
        self.under(RUNTIME_PSTRATUM_VERSION)
    }

    /// Distribution copy installed beside the CLI, outside /portalis so it can
    /// heal a deleted runtime directory.
    pub fn pstratum_source(&self) -> PathBuf {
        if self.is_user() {
            if let Some(value) = std::env::var_os("PORTALIS_PSTRATUM").filter(|v| !v.is_empty()) {
                return PathBuf::from(value);
            }
            if let Ok(exe) = std::env::current_exe() {
                if let Some(parent) = exe.parent() {
                    let sibling = parent.join("pstratum");
                    if sibling.exists() {
                        return sibling;
                    }
                }
            }
            return PathBuf::from(RUNTIME_PSTRATUM_SOURCE);
        }
        self.under(RUNTIME_PSTRATUM_SOURCE)
    }

    pub fn last_good(&self) -> PathBuf {
        self.state_dir().join("last-good.json")
    }

    pub fn lock_file(&self) -> PathBuf {
        self.state_dir().join("lock")
    }

    /// Cross-process lock outside the data root. It survives deletion of
    /// `/portalis`, so initialization and normal writers cannot both believe
    /// that they own the layout.
    pub fn cross_process_lock_file(&self) -> PathBuf {
        self.etc().join("write.lock")
    }

    /// Persistent queue of store switches that were deferred because a
    /// process still holds the previous active store open.
    pub fn pending_switches(&self) -> PathBuf {
        self.state_dir().join("pending-switches.json")
    }

    pub fn backup_root(&self) -> PathBuf {
        self.under(BACKUP_DIR)
    }

    pub fn stores_dir(&self) -> PathBuf {
        self.under(STORES_DIR)
    }

    pub fn host_deps_dir(&self) -> PathBuf {
        self.under(HOST_DEPS_DIR)
    }

    pub fn operation_journal(&self, label: &str) -> PathBuf {
        self.journals_dir()
            .join(format!("{OPERATION_JOURNAL_PREFIX}{label}.jsonl"))
    }

    pub fn db_dir(&self) -> PathBuf {
        self.under(DB_DIR)
    }

    pub fn db_file(&self) -> PathBuf {
        self.db_dir().join("db.sqlite")
    }

    pub fn store(&self) -> PathBuf {
        self.under(STORE_PATH)
    }

    pub fn store_etc(&self) -> PathBuf {
        self.under(STORE_ETC_DIR)
    }

    pub fn logs(&self) -> PathBuf {
        self.under(BUILDS_DIR)
    }

    /// Target root where packages get activated (symlink farm).
    pub fn target_root(&self) -> PathBuf {
        self.under("/")
    }

    pub(crate) fn ensure_data_root(&self) -> Result<()> {
        ensure_directory(&self.data_root())?;
        close_directory(&self.data_root(), 0o751)
    }

    pub(crate) fn ensure_data_layout(&self) -> Result<()> {
        self.ensure_data_root()?;
        for dir in [
            self.data_root(),
            self.db_dir(),
            self.state_dir(),
            self.stores_dir(),
            self.archive_root(),
            self.archive_software(),
            self.archive_configs(),
            self.archive_stores(),
            self.runtime_dir(),
            self.host_deps_dir(),
            self.journals_dir(),
            self.logs(),
        ] {
            ensure_directory(&dir)?;
        }
        // `clean --backups` reports a symlinked backup root and leaves the
        // target alone; the write paths reject it when they try to traverse it.
        let backup_is_symlink = std::fs::symlink_metadata(self.backup_root())
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false);
        if !backup_is_symlink {
            ensure_directory(&self.backup_root())?;
        }
        for (dir, mode) in [
            (self.data_root(), 0o751),
            (self.db_dir(), 0o751),
            (self.state_dir(), 0o751),
            (self.stores_dir(), 0o755),
            (self.archive_root(), 0o751),
            (self.archive_software(), 0o750),
            (self.archive_configs(), 0o700),
            (self.archive_stores(), 0o750),
            (self.runtime_dir(), 0o711),
            (self.host_deps_dir(), 0o700),
            (self.journals_dir(), 0o750),
            (self.logs(), 0o750),
        ] {
            close_directory(&dir, mode)?;
        }
        if !backup_is_symlink {
            close_directory(&self.backup_root(), 0o700)?;
        }
        Ok(())
    }

    pub fn is_initialized(&self) -> bool {
        self.data_root().join(".initialized").is_file()
    }

    /// Creates a user-owned layout and its marker without a root daemon.
    pub fn initialize_user_scope(&self) -> Result<()> {
        if !self.is_user() {
            bail!("user layout initialization requires user scope");
        }
        self.ensure_layout()?;
        if let Some(bin) = self.user_bin_root.as_ref() {
            ensure_directory(bin)?;
            close_directory(bin, 0o755)?;
        }
        let marker = self.data_root().join(".initialized");
        if !marker.exists() {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&marker)
                .with_context(|| format!("creating {}", marker.display()))?;
            file.write_all(b"user-scope\n")?;
            file.sync_all()?;
        }
        let etc_marker = self.etc().join("layout-initialized");
        if !etc_marker.exists() {
            std::fs::write(&etc_marker, b"user-scope\n")
                .with_context(|| format!("creating {}", etc_marker.display()))?;
        }
        Ok(())
    }

    pub fn require_initialized(&self) -> Result<()> {
        let marker = self.data_root().join(".initialized");
        if !marker.is_file() {
            if self.is_user() {
                bail!(
                    "user Portalis layout is not initialized: {}; run a write command such as install",
                    self.data_root().display()
                );
            }
            bail!("Portalis is not initialized; start portalisd or rerun the installer");
        }
        Ok(())
    }

    pub fn ensure_layout(&self) -> Result<()> {
        if !self.is_user()
            && std::env::var_os("PORTALIS_ROOT").is_some()
            && !is_root()
        {
            bail!("PORTALIS_ROOT is only available to root for write commands");
        }
        self.validate()?;
        for dir in [self.etc(), self.store(), self.store_etc()] {
            ensure_directory(&dir)?;
        }
        self.ensure_data_layout()?;
        close_directory(&self.etc(), 0o750)?;
        Ok(())
    }

    pub fn package_store_path(&self, name: &str, version: &str, recipe_sha: &str) -> PathBuf {
        let short = recipe_sha.get(..12).unwrap_or(recipe_sha);
        self.store().join(format!("{name}-{version}-{short}"))
    }
}

/// Root used by every path. An empty setting means the real root, not the
/// working directory.
fn root_from(value: Option<std::ffi::OsString>) -> PathBuf {
    value
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Identity of a live path without following its final component: the parent
/// directory's device/inode plus the file name. A bind mount can expose the same
/// directory under more than one absolute path, while `canonicalize` may still
/// return different spellings for the two views.
pub(crate) fn location_id(path: &Path) -> Option<(u64, u64, std::ffi::OsString)> {
    use std::os::unix::fs::MetadataExt;
    let parent = path.parent()?;
    let name = path.file_name()?.to_os_string();
    let meta = std::fs::metadata(parent).ok()?;
    Some((meta.dev(), meta.ino(), name))
}

#[cfg(test)]
mod tests;
