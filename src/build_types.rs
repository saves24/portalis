//! Types shared by the build orchestrator and the staging layer.
//!
//! Keeping them here removes the staging layer's dependency on the build
//! module while the build module still orchestrates staging.

use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};

use crate::paths::Paths;
use crate::recipe::{BuildManifest, Recipe};
use crate::util;

/// What a completed staging run produced: the store, its manifest and log.
pub struct BuildOutcome {
    pub store_path: PathBuf,
    pub manifest: BuildManifest,
    pub log_path: PathBuf,
}

/// Build parameters from appconfig/<package>/build.conf.
#[derive(Debug, Default, Clone)]
pub struct LocalFlags {
    pub cflags: Option<String>,
    pub cxxflags: Option<String>,
    pub rustflags: Option<String>,
    pub ldflags: Option<String>,
    pub bytes: Vec<u8>,
}

/// The inputs of one prebuilt package import.
pub(crate) struct BinaryJob<'a> {
    pub(crate) recipe: &'a Recipe,
    pub(crate) source: &'a mut std::fs::File,
    pub(crate) source_sha: &'a str,
    pub(crate) recipe_sha: &'a str,
    pub(crate) source_path: &'a Path,
    pub(crate) archive_sha256: &'a str,
    pub(crate) paths: &'a Paths,
    pub(crate) log_path: &'a Path,
    pub(crate) work: &'a Path,
    pub(crate) scrub_paths: bool,
    pub(crate) scrub_map: &'a [(String, String)],
    pub(crate) local: Option<&'a LocalFlags>,
    pub(crate) allow_path_leak: bool,
    pub(crate) log: &'a mut std::fs::File,
}

/// Store identity schema version.
pub(crate) const STORE_IDENTITY_SCHEMA: u32 = 7;

pub(crate) fn recipe_hash(
    recipe: &Recipe,
    local: Option<&LocalFlags>,
    dep_stores: &[PathBuf],
    scrub: bool,
) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    // Hashes fields that affect the store contents.
    let patches: Vec<(&str, &str, bool)> = recipe
        .build
        .patches
        .iter()
        .map(|patch| (patch.file.as_str(), patch.content.as_str(), patch.optional))
        .collect();
    hasher.update(serde_json::to_vec(&serde_json::json!({
        "package": &recipe.package,
        "kind": &recipe.source.kind,
        "sha256": &recipe.source.sha256,
        "source_dir": &recipe.source.dir,
        "system": &recipe.build.system,
        "args": &recipe.build.args,
        "cflags": &recipe.build.cflags,
        "cxxflags": &recipe.build.cxxflags,
        "rustflags": &recipe.build.rustflags,
        "isolation": &recipe.build.isolation,
        "env": &recipe.build.env,
        "network": &recipe.build.network,
        "writable": &recipe.build.writable,
        "read": &recipe.build.read,
        "patches": &patches,
        "setuid": &recipe.install.setuid,
        "setgid": &recipe.install.setgid,
        "prefix": &recipe.install.prefix,
        "deps_ignore": &recipe.install.deps_ignore,
    }))?);
    // Includes the store identity schema.
    hasher.update(b"identity-schema\0");
    hasher.update(STORE_IDENTITY_SCHEMA.to_le_bytes());
    if recipe.source.kind == "source" {
        hasher.update(b"sandbox\0");
        hasher.update([u8::from(util::sandbox_enabled())]);
        hasher.update(b"confinement\0");
        hasher.update(util::build_confinement().as_bytes());
        hasher.update(b"\0");
        // Hashes the host ABI fingerprint.
        hasher.update(b"host-abi\0");
        hasher.update(crate::host_abi::fingerprint()?.as_bytes());
        hasher.update(b"\0");
        // Constant marker for builds without an image.
        hasher.update(b"view\0");
        for (host, inside) in crate::util::sandbox::read_only_view() {
            hasher.update(host.as_bytes());
            hasher.update(b"\0");
            hasher.update(inside.as_bytes());
            hasher.update(b"\0");
        }
    }
    // Hashes the scrub switch.
    hasher.update(b"scrub\0");
    hasher.update([u8::from(scrub)]);
    let deps: Vec<String> = dep_stores
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    hasher.update(b"deps\0");
    for dep in deps {
        hasher.update(dep.as_bytes());
        hasher.update(b"\0");
    }
    if let Some(flags) = local {
        hasher.update(b"local\0");
        hasher.update(&flags.bytes);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

pub(crate) fn prune_logs(paths: &Paths, name: &str, version: &str, keep: usize) {
    let prefix = format!("{name}-{version}-");
    let Ok(entries) = fs::read_dir(paths.logs()) else {
        return;
    };
    let mut logs: Vec<_> = entries
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .collect();
    if logs.len() <= keep {
        return;
    }
    logs.sort_by_key(|entry| entry.metadata().and_then(|m| m.modified()).ok());
    for entry in logs.iter().take(logs.len() - keep) {
        let _ = fs::remove_file(entry.path());
    }
}
