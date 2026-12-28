//! Internal runtime selection and integrity checks.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

use crate::paths::Paths;

mod apparmor;
mod pstratum;
mod runtime;

pub(crate) use apparmor::*;
pub(crate) use pstratum::*;
pub(crate) use runtime::*;

const USER_SANDBOX_APPARMOR_PROFILE: &str = "abi <abi/4.0>,\ninclude <tunables/global>\n\nprofile portalis-user-pstratum /portalis/runtime/pstratum-sandbox flags=(unconfined) {\n  userns,\n  include if exists <local/portalis-user-pstratum>\n}\n";

#[derive(Debug, Clone)]
pub(crate) struct RuntimeSelection {
    pub(crate) path: PathBuf,
    pub(crate) version: Option<String>,
}

impl RuntimeSelection {
    pub(crate) fn version_text(&self) -> String {
        self.version.clone().unwrap_or_else(|| "unknown".into())
    }
}

pub(crate) fn select_for(paths: &Paths) -> Result<Option<RuntimeSelection>> {
    if paths.is_user() {
        let mut candidates = vec![paths.pstratum_source(), paths.pstratum()];
        candidates.dedup();
        for candidate in candidates {
            match std::fs::symlink_metadata(&candidate) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() {
                        if candidate != paths.pstratum() {
                            bail!(
                                "user-scope pstratum symlinks are only allowed at {}",
                                paths.pstratum().display()
                            );
                        }
                        let link_target = std::fs::read_link(&candidate)
                            .with_context(|| format!("reading symlink {}", candidate.display()))?;
                        let expected = PathBuf::from(crate::paths::RUNTIME_PSTRATUM_SANDBOX);
                        if link_target != expected {
                            bail!(
                                "user-scope pstratum symlink {} must point exactly at {}",
                                candidate.display(),
                                expected.display()
                            );
                        }
                        let target_metadata = std::fs::symlink_metadata(&expected)
                            .with_context(|| format!("inspecting {}", expected.display()))?;
                        if target_metadata.file_type().is_symlink() {
                            bail!("{} must not be a symbolic link", expected.display());
                        }
                        validate_user_pstratum_metadata(&expected, &target_metadata)?;
                        let version = pstratum_version_for(paths, &candidate);
                        return Ok(Some(RuntimeSelection {
                            path: candidate,
                            version,
                        }));
                    }
                    validate_user_pstratum_metadata(&candidate, &metadata)?;
                    let version = pstratum_version_for(paths, &candidate);
                    return Ok(Some(RuntimeSelection {
                        path: candidate,
                        version,
                    }));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("inspecting {}", candidate.display()))
                }
            }
        }
        return Ok(None);
    }
    let pstratum = paths.pstratum();
    match std::fs::symlink_metadata(&pstratum) {
        Ok(metadata) => {
            validate_pstratum(&pstratum, &metadata, paths.root == Path::new("/"))?;
            let (version, digest) = read_pstratum_marker(paths)
                .ok_or_else(|| anyhow::anyhow!("pstratum version marker is missing"))?;
            validate_pstratum_integrity(&pstratum, &digest)?;
            return Ok(Some(RuntimeSelection {
                path: pstratum,
                version: Some(version),
            }));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", pstratum.display()))
        }
    }

    Ok(None)
}
