use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

use super::fs::replace_private_file;
use super::legacy::Legacy;
use super::rewrite::rewrite_one;
use crate::paths::Paths;

/// True for the shell launcher shape written by the retired alcove/container
/// generator. Ordinary user scripts that merely mention the old helper name do
/// not match this shape.
fn is_legacy_launcher_text(text: &str) -> bool {
    text.lines()
        .any(|line| line.trim_start().starts_with("# moirse launcher for "))
        && text.contains("root='")
        && text.contains("target='")
}

pub(super) fn preflight_launchers(paths: &Paths, legacy: &Legacy) -> Result<()> {
    let bin = paths.under_path(Path::new("/usr/local/bin"));
    let entries = match fs::read_dir(&bin) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", bin.display())),
    };
    let old = legacy.containers.to_string_lossy();
    let marker = "# portalis-container-id=";
    for entry in entries {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let bytes = fs::read(entry.path())
            .with_context(|| format!("reading launcher {}", entry.path().display()))?;
        let has_marker = bytes
            .windows(marker.len())
            .any(|window| window == marker.as_bytes());
        let mentions_old = bytes
            .windows(old.len())
            .any(|window| window == old.as_bytes());
        if !has_marker && !mentions_old {
            continue;
        }
        let text = String::from_utf8(bytes)
            .with_context(|| format!("launcher {} is not UTF-8", entry.path().display()))?;
        if !is_legacy_launcher_text(&text) || !text.contains("__landlock-exec") {
            continue;
        }
        let id = launcher_container_id(&text).ok_or_else(|| {
            anyhow::anyhow!(
                "legacy launcher {} has no container id for migration",
                entry.path().display()
            )
        })?;
        if legacy_launcher_values(&text).is_none() {
            bail!(
                "legacy launcher {} has no readable package/target for migration",
                entry.path().display()
            );
        }
        let old_root = legacy.containers.join(&id);
        let new_root = paths.containers_dir().join(&id);
        let old_manifest = old_root.join("manifest.json");
        let new_manifest = new_root.join("manifest.json");
        if old_manifest.is_file() {
            let manifest = crate::container::layout::read_manifest_at(&old_manifest, &id)?;
            manifest.permissions.policy()?;
        } else if new_manifest.is_file() {
            let manifest = crate::container::layout::read_manifest_at(&new_manifest, &id)?;
            manifest.permissions.policy()?;
        } else if !old_root.join("root/.complete").exists()
            && !new_root.join("root/.complete").exists()
        {
            bail!(
                "legacy launcher {} names container {id}, but neither its manifest nor its completion marker exists",
                entry.path().display()
            );
        }
    }
    Ok(())
}

pub(super) fn rewrite_launchers(paths: &Paths, old_root: &Path, new_root: &Path) -> Result<()> {
    let bin = paths.under_path(Path::new("/usr/local/bin"));
    let entries = match fs::read_dir(&bin) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", bin.display())),
    };
    let old = old_root.to_string_lossy();
    let new = new_root.to_string_lossy();
    for entry in entries {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let bytes = fs::read(entry.path())
            .with_context(|| format!("reading launcher {}", entry.path().display()))?;
        let marker = "# portalis-container-id=";
        let has_marker = bytes
            .windows(marker.len())
            .any(|window| window == marker.as_bytes());
        let mentions_old = bytes
            .windows(old.len())
            .any(|window| window == old.as_bytes());
        if !has_marker && !mentions_old {
            continue;
        }
        let text = String::from_utf8(bytes)
            .with_context(|| format!("launcher {} is not UTF-8", entry.path().display()))?;
        let mut changed = false;
        let mut rewritten = rewrite_one(&old, &new, &text, &mut changed);
        if is_legacy_launcher_text(&text) {
            if let Ok(executable) = std::env::current_exe() {
                if let Some(value) = executable.to_str() {
                    if let Some(updated) = rewrite_launcher_binary(&rewritten, value) {
                        rewritten = updated;
                        changed = true;
                    }
                }
            }
        }
        if !has_marker {
            let Some(id) = launcher_container_id(&text) else {
                if mentions_old {
                    bail!(
                        "legacy container launcher {} names the old root but has no container id",
                        entry.path().display()
                    );
                }
                continue;
            };
            let marker_line = format!("{marker}{id}\n");
            rewritten = match rewritten.find('\n') {
                Some(position) => {
                    let mut with_marker =
                        String::with_capacity(rewritten.len() + marker_line.len());
                    with_marker.push_str(&rewritten[..=position]);
                    with_marker.push_str(&marker_line);
                    with_marker.push_str(&rewritten[position + 1..]);
                    with_marker
                }
                None => format!("{marker_line}{rewritten}"),
            };
            changed = true;
        }
        if changed {
            replace_private_file(&entry.path(), rewritten.as_bytes(), &meta)?;
        }
    }
    Ok(())
}

/// Old launchers embedded the executable path that existed at install time.
/// Keep the fallback reachable after an upgrade changes that path.
fn rewrite_launcher_binary(text: &str, executable: &str) -> Option<String> {
    if executable.contains('\'') || executable.contains('\n') {
        return None;
    }
    let mut changed = false;
    let mut result = String::with_capacity(text.len());
    for line in text.lines() {
        if line.trim_start().starts_with("moirse=") {
            result.push_str(&format!("moirse='{executable}'\n"));
            changed = true;
        } else {
            result.push_str(line);
            result.push('\n');
        }
    }
    if !text.ends_with('\n') {
        result.pop();
    }
    changed.then_some(result)
}

fn legacy_launcher_values(text: &str) -> Option<(String, String)> {
    let mut package = None;
    let mut target = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("# moirse launcher for ") {
            package = rest.split(" in ").next().map(str::to_string);
        }
        if let Some(rest) = line.strip_prefix("target='") {
            if let Some(value) = rest.strip_suffix('\'') {
                target = Some(value.to_string());
            }
        }
    }
    Some((package?, target?))
}

fn launcher_container_id(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        let Some(value) = line.strip_prefix("root=") else {
            continue;
        };
        let value = value.trim().trim_matches('\'');
        let path = Path::new(value);
        if path.file_name().and_then(|name| name.to_str()) != Some("root") {
            continue;
        }
        let id = path.parent()?.file_name()?.to_str()?;
        if !id.is_empty() && !id.contains('/') && id != "." && id != ".." {
            return Some(id.to_string());
        }
    }
    None
}
