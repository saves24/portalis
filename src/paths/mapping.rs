//! Mapping between logical package paths and concrete scope paths.

use super::constants::{ETC_DIR, STATE_DIR, VAR_ROOT};
use super::model::Paths;
use std::path::{Path, PathBuf};

impl Paths {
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
                return self
                    .user_data_root
                    .clone()
                    .expect("user data root")
                    .join(rest);
            }
            if text == ETC_DIR {
                return self.user_config_root.clone().expect("user config root");
            }
            if let Some(rest) = text.strip_prefix("/etc/portalis/") {
                return self
                    .user_config_root
                    .clone()
                    .expect("user config root")
                    .join(rest);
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
                    return self
                        .user_bin_root
                        .clone()
                        .expect("user bin root")
                        .join(rest);
                }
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

    pub(super) fn under(&self, p: &str) -> PathBuf {
        self.under_path(Path::new(p))
    }
}


