use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

/// File extensions and defaults that define the on-disk contract.
pub const RECIPE_EXTENSION: &str = "port";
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
pub const CONTAINERS_DIR: &str = "/portalis/containers";
pub const ARCHIVE_DIR: &str = "/portalis/archive";
pub const ARCHIVE_SOFTWARE_DIR: &str = "/portalis/archive/software";
pub const ARCHIVE_CONFIGS_DIR: &str = "/portalis/archive/configs";
pub const ARCHIVE_CONTAINERS_DIR: &str = "/portalis/archive/containers";
pub const RUNTIME_DIR: &str = "/portalis/runtime";
pub const RUNTIME_PWRAP: &str = "/portalis/runtime/pwrap";
pub const RUNTIME_PWRAP_VERSION: &str = "/portalis/runtime/pwrap.version";
pub const RUNTIME_PWRAP_SOURCE: &str = "/usr/lib/portalis/pwrap";
pub const HOST_DEPS_DIR: &str = "/portalis/db/host-deps";
pub const RECOVERY_DIR: &str = "/portalis/db/state/recovery";
pub const BUILDS_DIR: &str = "/portalis/db/builds";
pub const APPCONFIG_DIR: &str = "/portalis/db/appconfig";
pub const STORE_ETC_DIR: &str = "/portalis/db/store-etc";
/// Prefixes of the journal files kept below [`RECOVERY_DIR`].
pub const ACTIVATION_JOURNAL_PREFIX: &str = "activation-journal-";
pub const OPERATION_JOURNAL_PREFIX: &str = "operation-journal-";
pub const ROLLBACK_JOURNAL_PREFIX: &str = "rollback-adopted-";
/// The operation marker file name in the state directory.
pub const OPERATION_MARKER: &str = "operation";
/// The activation marker file name in the state directory.
pub const ACTIVATING_MARKER: &str = "activating";
/// The systemd unit that applies deferred activations.
pub const SHUTDOWN_UNIT: &str = "portalis.service";

/// True when the path names a recipe file.
pub fn is_recipe(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()) == Some(RECIPE_EXTENSION)
}

/// All filesystem locations used by Portalis.
#[derive(Clone, Debug)]
pub struct Paths {
    pub root: PathBuf,
    config_root: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self::new()
    }
}

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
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
                    Ok(()) => {}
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

impl Paths {
    pub fn new() -> Self {
        let root = root_from(std::env::var_os("PORTALIS_ROOT"));
        Self {
            config_root: root.clone(),
            root,
        }
    }

    /// Builds a path set rooted at `root`, used by tests and sandboxes.
    pub fn at(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            config_root: root.clone(),
            root,
        }
    }

    /// Reads policy, trusted keys and the signing key from `root`.
    pub fn with_config_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.config_root = root.into();
        self
    }

    pub(crate) fn config_etc(&self) -> PathBuf {
        if self.config_root == Path::new("/") {
            PathBuf::from(ETC_DIR)
        } else {
            self.config_root.join(ETC_DIR.trim_start_matches('/'))
        }
    }

    /// Prepends the configured root to an absolute path inside it.
    pub fn under_path(&self, p: &std::path::Path) -> PathBuf {
        if self.root == Path::new("/") {
            p.to_path_buf()
        } else {
            let relative = p.strip_prefix(Path::new("/")).unwrap_or(p);
            self.root.join(relative)
        }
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
        if self.root == Path::new("/") {
            PathBuf::from(p)
        } else {
            self.root.join(p.trim_start_matches('/'))
        }
    }

    pub fn etc(&self) -> PathBuf {
        self.under(ETC_DIR)
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_etc().join(CONFIG_NAME)
    }

    pub fn recipe_file(&self, name: &str) -> PathBuf {
        self.recipes().join(format!("{name}.{RECIPE_EXTENSION}"))
    }

    pub fn recipes(&self) -> PathBuf {
        self.config_etc().join("packages")
    }

    pub fn trusted_keys(&self) -> PathBuf {
        self.config_etc().join("trusted-keys")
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

    pub fn archive_containers(&self) -> PathBuf {
        self.under(ARCHIVE_CONTAINERS_DIR)
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.under(RUNTIME_DIR)
    }

    pub fn pwrap(&self) -> PathBuf {
        self.under(RUNTIME_PWRAP)
    }

    pub fn pwrap_version(&self) -> PathBuf {
        self.under(RUNTIME_PWRAP_VERSION)
    }

    /// Distribution copy installed beside the CLI, outside /portalis so it can
    /// heal a deleted runtime directory.
    pub fn pwrap_source(&self) -> PathBuf {
        self.under(RUNTIME_PWRAP_SOURCE)
    }

    pub fn shutdown_unit(&self) -> PathBuf {
        self.under(&format!(
            "/etc/systemd/system/shutdown.target.wants/{SHUTDOWN_UNIT}"
        ))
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

    pub fn activation_marker(&self) -> PathBuf {
        self.state_dir().join(ACTIVATING_MARKER)
    }

    pub fn operation_marker(&self) -> PathBuf {
        self.state_dir().join(OPERATION_MARKER)
    }

    /// Persistent queue of container switches that were deferred because a
    /// process still holds the previous active container open.
    pub fn pending_switches(&self) -> PathBuf {
        self.state_dir().join("pending-switches.json")
    }

    pub fn backup_root(&self) -> PathBuf {
        self.under(BACKUP_DIR)
    }

    pub fn containers_dir(&self) -> PathBuf {
        self.under(CONTAINERS_DIR)
    }

    pub fn host_deps_dir(&self) -> PathBuf {
        self.under(HOST_DEPS_DIR)
    }

    pub fn activation_journal(&self, pkg: &str) -> PathBuf {
        self.journals_dir()
            .join(format!("{ACTIVATION_JOURNAL_PREFIX}{pkg}.jsonl"))
    }

    pub fn operation_journal(&self, label: &str) -> PathBuf {
        self.journals_dir()
            .join(format!("{OPERATION_JOURNAL_PREFIX}{label}.jsonl"))
    }

    pub fn rollback_journal(&self, id: i64) -> PathBuf {
        self.journals_dir()
            .join(format!("{ROLLBACK_JOURNAL_PREFIX}{id}.json"))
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

    pub fn appconfig(&self) -> PathBuf {
        self.under(APPCONFIG_DIR)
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
            self.containers_dir(),
            self.archive_root(),
            self.archive_software(),
            self.archive_configs(),
            self.archive_containers(),
            self.runtime_dir(),
            self.host_deps_dir(),
            self.journals_dir(),
            self.logs(),
            self.appconfig(),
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
            (self.containers_dir(), 0o755),
            (self.archive_root(), 0o751),
            (self.archive_software(), 0o750),
            (self.archive_configs(), 0o700),
            (self.archive_containers(), 0o750),
            (self.runtime_dir(), 0o711),
            (self.host_deps_dir(), 0o755),
            (self.journals_dir(), 0o750),
            (self.logs(), 0o750),
            (self.appconfig(), 0o750),
        ] {
            close_directory(&dir, mode)?;
        }
        if !backup_is_symlink {
            close_directory(&self.backup_root(), 0o700)?;
        }
        Ok(())
    }

    pub fn require_initialized(&self) -> Result<()> {
        let marker = self.data_root().join(".initialized");
        if !marker.is_file() {
            bail!(
                "Portalis is not initialized; start portalisd or rerun the installer"
            );
        }
        Ok(())
    }

    pub fn ensure_layout(&self) -> Result<()> {
        if std::env::var_os("PORTALIS_ROOT").is_some() && !is_root() {
            bail!("PORTALIS_ROOT is only available to root for write commands");
        }
        self.validate()?;
        for dir in [
            self.etc(),
            self.recipes(),
            self.trusted_keys(),
            self.store(),
            self.store_etc(),
            self.appconfig(),
        ] {
            ensure_directory(&dir)?;
        }
        self.ensure_data_layout()?;
        // Recipe and trusted-key directories 0750; the data directories are
        // closed by ensure_data_layout.
        for (dir, mode) in [
            (self.etc(), 0o750),
            (self.recipes(), 0o750),
            (self.trusted_keys(), 0o750),
        ] {
            close_directory(&dir, mode)?;
        }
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
mod tests {
    use super::*;

    #[test]
    fn data_paths_share_the_new_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(dir.path());
        paths.ensure_layout().expect("layout");
        let root = dir.path().join("portalis");
        for path in [
            paths.data_root(),
            paths.db_dir(),
            paths.state_dir(),
            paths.archive_root(),
            paths.archive_software(),
            paths.archive_configs(),
            paths.containers_dir(),
            paths.runtime_dir(),
            paths.archive_containers(),
            paths.host_deps_dir(),
            paths.journals_dir(),
            paths.logs(),
            paths.appconfig(),
        ] {
            assert!(
                path.starts_with(&root),
                "{} is outside {}",
                path.display(),
                root.display()
            );
            assert!(path.is_dir(), "{} was not created", path.display());
        }
        assert!(!dir.path().join("var/lib/portalis").exists());
        assert!(!dir.path().join("var/db/portalis").exists());
        assert!(!dir.path().join("var/log/portalis").exists());
    }

    #[test]
    fn an_empty_root_setting_means_the_real_root() {
        assert_eq!(root_from(None), PathBuf::from("/"));
        assert_eq!(root_from(Some("".into())), PathBuf::from("/"));
        assert_eq!(
            root_from(Some("/tmp/sandbox".into())),
            PathBuf::from("/tmp/sandbox")
        );
    }

    #[test]
    fn a_symlinked_layout_directory_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).expect("root");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).expect("outside");
        std::os::unix::fs::symlink(&outside, root.join("etc")).expect("etc link");
        let paths = Paths::at(&root);
        let error = paths
            .ensure_layout()
            .expect_err("symlinked layout accepted");
        assert!(format!("{error}").contains("symlink"), "{error:#}");
    }

    #[test]
    fn alias_paths_have_the_same_location_identity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real");
        std::fs::create_dir_all(&real).expect("real");
        let file = real.join("file");
        std::fs::write(&file, b"x").expect("file");
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias).expect("alias");
        assert_eq!(
            location_id(&real.join("file")),
            location_id(&alias.join("file"))
        );
    }
}
