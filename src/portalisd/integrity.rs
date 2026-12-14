//! Read-only software integrity checks for portalisd.
//!
//! This verifies the immutable package copies below the store, live links,
//! stored manifests and local signatures. User configuration and `/var` data
//! are deliberately outside this scan; the installer preserves them.

use crate::paths::Paths;
use crate::sign;
use anyhow::{bail, Context, Result};
use rusqlite::{params, OpenFlags, OptionalExtension};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

const MAX_PROBLEMS: usize = 100;
const STORE_ONLY_MARKER: &str = ".portalis-store-only";
const MAX_PROBLEM_BYTES: usize = 48 * 1024;

struct ManifestRecord {
    sha: String,
    mode: u32,
}

/// Returns human-readable integrity problems, capped so a damaged store cannot
/// grow the IPC response without bound.
pub fn problems(paths: &Paths) -> Result<Vec<String>> {
    let db = paths.db_file();
    if !db.is_file() {
        let mut out = Vec::new();
        let mut omitted = 0usize;
        push(
            &mut out,
            &mut omitted,
            "software: the package database is missing".into(),
        );
        append_container_problems(paths, &mut out, &mut omitted)?;
        if omitted > 0 {
            out.push(format!(
                "software: {omitted} more integrity problem(s) were not listed"
            ));
        }
        return Ok(out);
    }
    let conn = rusqlite::Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .with_context(|| format!("opening {}", db.display()))?;
    conn.execute_batch("BEGIN DEFERRED")
        .context("starting a read snapshot for the integrity scan")?;
    let packages = {
        let mut stmt = conn.prepare(
            "SELECT name, manifest_digest, store_path, signature FROM packages ORDER BY name",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?.unwrap_or_default(),
            ))
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };

    let store = paths.store();
    let mut out = Vec::new();
    let mut omitted = 0usize;
    for (pkg, manifest_digest, package_store, signature) in packages {
        let manifest = check_manifest(&conn, &pkg, &manifest_digest, &mut out, &mut omitted)?;
        check_signature(
            &conn,
            paths,
            &pkg,
            &manifest_digest,
            &signature,
            &mut out,
            &mut omitted,
        )?;
        let files = {
            let mut stmt = conn.prepare(
                "SELECT path, sha256, link_target, mode FROM files
                 WHERE pkg = ?1 ORDER BY path",
            )?;
            let rows = stmt.query_map(params![pkg], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, u32>(3)?,
                ))
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        if let Some(manifest) = manifest.as_ref() {
            check_manifest_files(&pkg, manifest, &files, &mut out, &mut omitted);
        }
        let store_only = Path::new(&package_store)
            .join(STORE_ONLY_MARKER)
            .is_file();
        for (path, sha, link_target, mode) in files {
            if path.contains("__pycache__") {
                continue;
            }
            if sha.is_empty() {
                if !store_only && !is_config_or_data(&path) {
                    check_live_symlink(&pkg, &path, &link_target, paths, &mut out, &mut omitted);
                }
                continue;
            }
            check_store_file(&pkg, &path, &sha, &link_target, mode, &store, &mut out, &mut omitted);
            if !store_only && !is_config_or_data(&path) {
                check_live_file(&pkg, &path, &link_target, paths, &mut out, &mut omitted);
            }
        }
    }
    append_container_problems(paths, &mut out, &mut omitted)?;
    if omitted > 0 {
        out.push(format!(
            "software: {omitted} more integrity problem(s) were not listed"
        ));
    }
    conn.execute_batch("COMMIT")
        .context("finishing the integrity read snapshot")?;
    Ok(out)
}

fn append_container_problems(
    paths: &Paths,
    out: &mut Vec<String>,
    omitted: &mut usize,
) -> Result<()> {
    for message in crate::container::verify::inspect(paths)? {
        push(out, omitted, message);
    }
    Ok(())
}

/// Integrity findings split into actual failures and status-only observations.
/// A missing trusted key or a missing manifest is an unverified condition, not
/// evidence that installed files were modified.
#[derive(Debug, Clone, Default)]
pub struct IntegrityFindings {
    pub failures: Vec<String>,
    pub unverified: Vec<String>,
    pub manifest_missing: Vec<String>,
}

impl IntegrityFindings {
    pub fn messages(&self) -> Vec<String> {
        let mut all = self.failures.clone();
        all.extend(self.unverified.iter().cloned());
        all.extend(self.manifest_missing.iter().cloned());
        all
    }

    pub fn has_failures(&self) -> bool {
        !self.failures.is_empty()
    }
}

pub fn findings(paths: &Paths) -> Result<IntegrityFindings> {
    let mut report = IntegrityFindings::default();
    for message in problems(paths)? {
        if message.starts_with("unverified:") {
            report.unverified.push(message);
        } else if message.starts_with("manifest-missing:") {
            report.manifest_missing.push(message);
        } else {
            report.failures.push(message);
        }
    }
    Ok(report)
}

/// Only definite tampering, missing files or broken manifest/live-link state.
/// Configuration gaps such as missing trusted keys are intentionally excluded.
pub fn failures(paths: &Paths) -> Result<Vec<String>> {
    Ok(findings(paths)?.failures)
}

fn check_signature(
    conn: &rusqlite::Connection,
    paths: &Paths,
    pkg: &str,
    manifest_digest: &str,
    signature: &str,
    out: &mut Vec<String>,
    omitted: &mut usize,
) -> Result<()> {
    let require = require_signature(paths)?;
    if signature.is_empty() {
        if require {
            push(
                out,
                omitted,
                format!("unverified: {pkg} is unsigned and security.require_signature is true"),
            );
        }
        return Ok(());
    }
    let canonical: Option<String> = conn
        .query_row(
            "SELECT canonical FROM manifests WHERE pkg = ?1",
            params![pkg],
            |row| row.get(0),
        )
        .optional()
        .with_context(|| format!("reading the manifest of {pkg} for signature verification"))?;
    let Some(canonical) = canonical else {
        push(
            out,
            omitted,
            format!("manifest-missing: {pkg} is signed but has no stored manifest to verify"),
        );
        return Ok(());
    };
    if !manifest_digest.is_empty()
        && digest(canonical.as_bytes()) != manifest_digest
    {
        push(
            out,
            omitted,
            format!("software: {pkg} signature baseline does not match the stored manifest"),
        );
        return Ok(());
    }
    let trusted = paths.trusted_keys();
    let has_keys = match sign::has_trusted_keys(&trusted) {
        Ok(value) => value,
        Err(error) => {
            push(
                out,
                omitted,
                format!("unverified: cannot read trusted keys for {pkg}: {error:#}"),
            );
            return Ok(());
        }
    };
    if !has_keys {
        if !allow_unverified() {
            push(
                out,
                omitted,
                format!(
                    "unverified: {pkg} is signed but no trusted keys are configured in {}",
                    trusted.display()
                ),
            );
        }
        return Ok(());
    }
    match sign::verify_bytes(canonical.as_bytes(), signature, &trusted) {
        Ok(true) => Ok(()),
        Ok(false) => {
            push(
                out,
                omitted,
                format!(
                    "software: the signature of {pkg} is not accepted by any key in {}",
                    trusted.display()
                ),
            );
            Ok(())
        }
        Err(error) => {
            push(
                out,
                omitted,
                format!("software: cannot verify the signature of {pkg}: {error:#}"),
            );
            Ok(())
        }
    }
}

fn require_signature(paths: &Paths) -> Result<bool> {
    let path = paths.config_file();
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, raw)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "security.require_signature" {
            continue;
        }
        let value = raw.split('#').next().unwrap_or_default().trim();
        let value = value.trim_matches('"').trim_matches('\'');
        return match value {
            "true" => Ok(true),
            "false" => Ok(false),
            other => bail!(
                "security.require_signature must be true or false, found {other}"
            ),
        };
    }
    Ok(false)
}

fn allow_unverified() -> bool {
    matches!(
        std::env::var("PORTALIS_ALLOW_UNVERIFIED").ok().as_deref(),
        Some("1") | Some("true") | Some("TRUE")
    )
}

fn check_manifest(
    conn: &rusqlite::Connection,
    pkg: &str,
    expected: &str,
    out: &mut Vec<String>,
    omitted: &mut usize,
) -> Result<Option<HashMap<String, ManifestRecord>>> {
    let canonical: Option<String> = conn
        .query_row(
            "SELECT canonical FROM manifests WHERE pkg = ?1",
            params![pkg],
            |row| row.get(0),
        )
        .optional()
        .with_context(|| format!("reading the manifest of {pkg}"))?;
    let Some(canonical) = canonical else {
        push(out, omitted, format!("manifest-missing: {pkg} has no stored manifest"));
        return Ok(None);
    };
    if expected.is_empty() {
        push(
            out,
            omitted,
            format!("manifest-missing: {pkg} has no manifest digest baseline"),
        );
    } else if digest(canonical.as_bytes()) != expected {
        push(
            out,
            omitted,
            format!("software: the stored manifest of {pkg} does not match its digest"),
        );
        return Ok(None);
    }
    parse_manifest(pkg, &canonical, out, omitted)
}

fn parse_manifest(
    pkg: &str,
    canonical: &str,
    out: &mut Vec<String>,
    omitted: &mut usize,
) -> Result<Option<HashMap<String, ManifestRecord>>> {
    let value: serde_json::Value = match serde_json::from_str(canonical) {
        Ok(value) => value,
        Err(error) => {
            push(
                out,
                omitted,
                format!("software: cannot parse the stored manifest of {pkg}: {error}"),
            );
            return Ok(None);
        }
    };
    let Some(files) = value.get("files").and_then(|files| files.as_array()) else {
        push(
            out,
            omitted,
            format!("software: the stored manifest of {pkg} has no files array"),
        );
        return Ok(None);
    };
    let mut records = HashMap::with_capacity(files.len());
    for file in files {
        let Some(path) = file.get("path").and_then(|path| path.as_str()) else {
            push(
                out,
                omitted,
                format!("software: the stored manifest of {pkg} has a file without a path"),
            );
            continue;
        };
        if path.contains("__pycache__") {
            continue;
        }
        let sha = file
            .get("sha256")
            .and_then(|sha| sha.as_str())
            .unwrap_or_default()
            .to_string();
        let mode = file
            .get("mode")
            .and_then(|mode| mode.as_u64())
            .unwrap_or(0) as u32;
        records.insert(path.to_string(), ManifestRecord { sha, mode });
    }
    Ok(Some(records))
}

fn check_manifest_files(
    pkg: &str,
    manifest: &HashMap<String, ManifestRecord>,
    files: &[(String, String, String, u32)],
    out: &mut Vec<String>,
    omitted: &mut usize,
) {
    let recorded: HashMap<&str, (&str, u32)> = files
        .iter()
        .map(|(path, sha, _, mode)| (path.as_str(), (sha.as_str(), *mode)))
        .collect();
    for (path, expected) in manifest {
        let Some((sha, mode)) = recorded.get(path.as_str()) else {
            if !is_config_or_data(path) {
                push(
                    out,
                    omitted,
                    format!("software: {pkg} is missing the manifest row for {path}"),
                );
            }
            continue;
        };
        if *sha != expected.sha {
            push(
                out,
                omitted,
                format!("software: {pkg} records a different hash for {path}"),
            );
        }
        if expected.mode != 0 && *mode != expected.mode {
            push(
                out,
                omitted,
                format!("software: {pkg} records a different mode for {path}"),
            );
        }
    }
    for (path, _, _, _) in files {
        if path.contains("__pycache__") {
            continue;
        }
        if !manifest.contains_key(path) && !is_config_or_data(path) {
            push(
                out,
                omitted,
                format!("software: {pkg} has {path}, which is absent from its manifest"),
            );
        }
    }
}

// Config and persistent data are not activated as store rows. A full check
// needs the recipe preserve list and the installer's policy rules.
fn is_config_or_data(path: &str) -> bool {
    const ROOTS: [&str; 5] = ["/etc", "/var", "/home", "/root", "/run"];
    ROOTS.iter().any(|root| path == *root || path.starts_with(&format!("{root}/")))
}

fn check_live_file(
    pkg: &str,
    path: &str,
    link_target: &str,
    paths: &Paths,
    out: &mut Vec<String>,
    omitted: &mut usize,
) {
    let live = paths.under_path(Path::new(path));
    match fs::symlink_metadata(&live) {
        Ok(meta) if meta.file_type().is_symlink() => match fs::read_link(&live) {
            Ok(current) if current == Path::new(link_target) => {}
            Ok(_) => push(
                out,
                omitted,
                format!("software: {pkg} {path} points to a different store file"),
            ),
            Err(error) => push(
                out,
                omitted,
                format!("software: cannot read live link {pkg} {path}: {error}"),
            ),
        },
        Ok(_) => push(
            out,
            omitted,
            format!("software: {pkg} {path} is no longer a link to its store file"),
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => push(
            out,
            omitted,
            format!("software: {pkg} live path {path} is missing"),
        ),
        Err(error) => push(
            out,
            omitted,
            format!("software: cannot inspect live path {pkg} {path}: {error}"),
        ),
    }
}

fn check_live_symlink(
    pkg: &str,
    path: &str,
    link_target: &str,
    paths: &Paths,
    out: &mut Vec<String>,
    omitted: &mut usize,
) {
    let live = paths.under_path(Path::new(path));
    match fs::symlink_metadata(&live) {
        Ok(meta) if meta.file_type().is_symlink() => match fs::read_link(&live) {
            Ok(current) if current == Path::new(link_target) => {}
            Ok(_) => push(
                out,
                omitted,
                format!("software: {pkg} symlink {path} has a different target"),
            ),
            Err(error) => push(
                out,
                omitted,
                format!("software: cannot read symlink {pkg} {path}: {error}"),
            ),
        },
        Ok(_) => push(
            out,
            omitted,
            format!("software: {pkg} {path} is no longer a symlink"),
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => push(
            out,
            omitted,
            format!("software: {pkg} symlink {path} is missing"),
        ),
        Err(error) => push(
            out,
            omitted,
            format!("software: cannot inspect symlink {pkg} {path}: {error}"),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn check_store_file(
    pkg: &str,
    path: &str,
    expected: &str,
    link_target: &str,
    mode: u32,
    store: &Path,
    out: &mut Vec<String>,
    omitted: &mut usize,
) {
    let target = Path::new(link_target);
    if link_target.is_empty() || !target.is_absolute() {
        push(
            out,
            omitted,
            format!("software: {pkg} records an invalid store path for {path}"),
        );
        return;
    }
    if !target.starts_with(store) {
        push(
            out,
            omitted,
            format!("software: {pkg} records {path} outside the store"),
        );
        return;
    }
    let metadata = match fs::symlink_metadata(target) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            push(
                out,
                omitted,
                format!("software: {pkg} is missing {path} ({})", target.display()),
            );
            return;
        }
        Err(error) => {
            push(
                out,
                omitted,
                format!("software: cannot inspect {pkg} {path}: {error}"),
            );
            return;
        }
    };
    if !metadata.file_type().is_file() {
        push(
            out,
            omitted,
            format!("software: {pkg} {path} is not a regular store file"),
        );
        return;
    }
    if mode != 0 {
        let actual = metadata.permissions().mode() & 0o7777;
        if actual != mode {
            push(
                out,
                omitted,
                format!(
                    "software: {pkg} {path} has mode {actual:o}, expected {mode:o}"
                ),
            );
        }
    }
    match hash(target) {
        Ok(actual) if actual == expected => {}
        Ok(_) => push(
            out,
            omitted,
            format!("software: {pkg} {path} was modified"),
        ),
        Err(error) => push(
            out,
            omitted,
            format!("software: cannot hash {pkg} {path}: {error}"),
        ),
    }
}

fn push(out: &mut Vec<String>, omitted: &mut usize, message: String) {
    let bytes: usize = out.iter().map(String::len).sum();
    if out.len() < MAX_PROBLEMS && bytes + message.len() <= MAX_PROBLEM_BYTES {
        out.push(message);
    } else {
        *omitted += 1;
    }
}

fn digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn hash(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .with_context(|| format!("reading {}", path.display()))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}
