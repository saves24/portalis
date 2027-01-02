//! Layout validation, creation and initialization.

use super::detect::is_root;
use super::model::Paths;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

/// One directory in the unified layout, as created and checked by
/// `ensure_data_layout`, `layout_init` and doctor.
pub(crate) struct LayoutDirectory {
    pub(crate) label: &'static str,
    pub(crate) path: PathBuf,
    pub(crate) mode: u32,
    pub(crate) allow_symlink: bool,
}

impl LayoutDirectory {
    fn new(label: &'static str, path: PathBuf, mode: u32, allow_symlink: bool) -> Self {
        Self {
            label,
            path,
            mode,
            allow_symlink,
        }
    }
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
                        std::fs::set_permissions(&current, std::fs::Permissions::from_mode(0o755))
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

impl Paths {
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

    pub(crate) fn layout_directories(&self) -> Vec<LayoutDirectory> {
        vec![
            LayoutDirectory::new("data root", self.data_root(), 0o751, false),
            LayoutDirectory::new("database", self.db_dir(), 0o751, false),
            LayoutDirectory::new("state", self.state_dir(), 0o751, false),
            LayoutDirectory::new("host dependencies", self.host_deps_dir(), 0o700, false),
            LayoutDirectory::new("journals", self.journals_dir(), 0o750, false),
            LayoutDirectory::new("build logs", self.logs(), 0o750, false),
            LayoutDirectory::new("stores", self.stores_dir(), 0o755, false),
            LayoutDirectory::new("archive", self.archive_root(), 0o751, false),
            LayoutDirectory::new("configuration", self.etc(), 0o750, false),
            LayoutDirectory::new("store", self.store(), 0o700, false),
        ]
    }

    pub(crate) fn ensure_data_root(&self) -> Result<()> {
        ensure_directory(&self.data_root())?;
        close_directory(&self.data_root(), 0o751)
    }

    pub(crate) fn ensure_data_layout(&self) -> Result<()> {
        for dir in self.layout_directories() {
            let is_symlink = std::fs::symlink_metadata(&dir.path)
                .map(|meta| meta.file_type().is_symlink())
                .unwrap_or(false);
            if dir.allow_symlink && is_symlink {
                // Preserve the symlink: skip creation and chmod so later
                // write paths can reject or handle it themselves.
                continue;
            }
            ensure_directory(&dir.path)?;
            close_directory(&dir.path, dir.mode)?;
        }
        Ok(())
    }

    pub fn is_initialized(&self) -> bool {
        self.data_root()
            .join(crate::layout_init::INTERNAL_MARKER)
            .is_file()
    }

    /// Creates a user-owned layout and its marker.
    pub fn initialize_user_scope(&self) -> Result<()> {
        if !self.is_user() {
            bail!("user layout initialization requires user scope");
        }
        self.ensure_layout()?;
        if let Some(bin) = self.user_bin_root.as_ref() {
            ensure_directory(bin)?;
            close_directory(bin, 0o755)?;
        }
        let marker = self.data_root().join(crate::layout_init::INTERNAL_MARKER);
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
        let etc_marker = self.etc().join(crate::layout_init::EXTERNAL_MARKER);
        if !etc_marker.exists() {
            std::fs::write(&etc_marker, b"user-scope\n")
                .with_context(|| format!("creating {}", etc_marker.display()))?;
        }
        Ok(())
    }

    pub fn require_initialized(&self) -> Result<()> {
        let marker = self.data_root().join(crate::layout_init::INTERNAL_MARKER);
        if !marker.is_file() {
            if self.is_user() {
                bail!(
                    "user Portalis layout is not initialized: {}; run a write command such as install",
                    self.data_root().display()
                );
            }
            bail!("Portalis is not initialized; run the installer or a write command as root");
        }
        Ok(())
    }

    pub fn ensure_initialized_for_write(&self) -> Result<()> {
        if self.is_initialized() {
            return Ok(());
        }
        if self.is_user() {
            bail!(
                "user Portalis layout is not initialized: {}; run a write command such as install",
                self.data_root().display()
            );
        }
        if !crate::util::is_root() {
            bail!("Portalis is not initialized; run the installer or a write command as root");
        }
        let outcome = crate::layout_init::initialize_locked(self)?;
        if outcome == crate::layout_init::InitOutcome::AttentionRequired {
            bail!("Portalis data root needs manual attention; refusing to modify it");
        }
        Ok(())
    }

    pub fn ensure_layout(&self) -> Result<()> {
        if !self.is_user() && std::env::var_os("PORTALIS_ROOT").is_some() && !is_root() {
            bail!("PORTALIS_ROOT is only available to root for write commands");
        }
        self.validate()?;
        // The layout table covers etc/store as well; the store stays
        // owner-only (0o700) so ordinary users cannot execute staged setuid
        // binaries.
        self.ensure_data_layout()?;
        Ok(())
    }
}
