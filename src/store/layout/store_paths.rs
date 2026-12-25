//! Store and launcher path helpers.

use std::path::PathBuf;

use super::types::*;
use crate::paths::Paths;

/// The stable on-disk directory name for one store ID.
pub(crate) fn directory_name(name: &str, version: &str, id: &str) -> String {
    format!("{name}-{}@{}", sanitise(version, "0"), short_id(id))
}

pub(crate) fn active_store_path(paths: &Paths, name: &str, directory: &str) -> PathBuf {
    stores(paths).join(name).join(directory)
}

/// Command targets exposed by a store. New manifests record the full
/// command list; single-entry manifests fall back to the entry field.
pub(crate) fn launcher_commands(manifest: &Manifest) -> Vec<String> {
    let mut commands = manifest.commands.clone();
    if commands.is_empty() {
        if let Some(entry) = &manifest.entry {
            commands.push(entry.clone());
        }
    }
    commands.sort();
    commands.dedup();
    commands
}

pub(crate) fn store_id(name: &str, version: &str, archive_sha: &str) -> String {
    format!(
        "{}-{}-{}",
        sanitise(name, "pkg"),
        sanitise(version, "0"),
        archive_sha.get(..12).unwrap_or(archive_sha)
    )
}

/// Store ID that mixes the plan fingerprint into the directory name.
pub(crate) fn fingerprinted_store_id(
    name: &str,
    version: &str,
    archive_sha: &str,
    plan_fingerprint: &str,
) -> String {
    let hash = crate::util::sha256_bytes(
        format!("portalis-store-v2\n{archive_sha}\n{plan_fingerprint}").as_bytes(),
    );
    format!(
        "{}-{}-{}",
        sanitise(name, "pkg"),
        sanitise(version, "0"),
        &hash[..12]
    )
}

fn sanitise(value: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') {
            out.push(character);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

pub(crate) fn stores(paths: &Paths) -> PathBuf {
    paths.stores_dir()
}
