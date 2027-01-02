//! Accessors for the concrete directories and files in a path set.

use super::constants::{
    ARCHIVE_DIR, BUILDS_DIR, DB_DIR, ETC_DIR, HOST_DEPS_DIR, RECOVERY_DIR, STATE_DIR, STORES_DIR,
    STORE_PATH, VAR_ROOT,
};
use super::model::Paths;
use std::path::PathBuf;

impl Paths {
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

    pub fn lock_file(&self) -> PathBuf {
        self.state_dir().join("lock")
    }

    /// Cross-process lock outside the data root. It survives deletion of
    /// `/portalis`; initialization and normal writers cannot both believe
    /// that they own the layout.
    pub fn cross_process_lock_file(&self) -> PathBuf {
        self.etc().join("write.lock")
    }

    pub fn stores_dir(&self) -> PathBuf {
        self.under(STORES_DIR)
    }

    pub fn host_deps_dir(&self) -> PathBuf {
        self.under(HOST_DEPS_DIR)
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

    pub fn logs(&self) -> PathBuf {
        self.under(BUILDS_DIR)
    }

    /// Target root where packages get activated (symlink farm).
    pub fn target_root(&self) -> PathBuf {
        self.under("/")
    }

    /// Path of a package in the stage Store: the build-time staging area, not
    /// the published Store (which uses store/layout).
    pub fn package_store_path(&self, name: &str, version: &str, recipe_sha: &str) -> PathBuf {
        let short = recipe_sha.get(..12).unwrap_or(recipe_sha);
        self.store().join(format!("{name}-{version}-{short}"))
    }
}
