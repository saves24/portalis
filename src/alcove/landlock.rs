//! The unprivileged launcher used when bubblewrap cannot create a user
//! namespace: Landlock for the file view and a socket filter for the network.
use anyhow::{bail, Context, Result};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use super::policy::{self, BindPath};

/// Runs `target` (a path inside the alcove) under the alcove policy.
pub(crate) fn exec(root: &str, package: &str, target: &str, args: &[String]) -> Result<()> {
    let root = PathBuf::from(root);
    if !root.is_absolute() || !root.join(".complete").exists() {
        bail!("not an alcove root: {}", root.display());
    }
    if package.is_empty()
        || package.len() > 64
        || !package
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        bail!("invalid package name: {package:?}");
    }
    let alcoves = crate::paths::Paths::new().state_dir().join("alcoves");
    let canonical_alcoves = alcoves
        .canonicalize()
        .with_context(|| format!("resolving {}", alcoves.display()))?;
    if !root.canonicalize()?.starts_with(&canonical_alcoves) {
        bail!("not an alcove below {}", canonical_alcoves.display());
    }
    if !target.starts_with('/') || target.split('/').any(|part| part == "..") {
        bail!("entry target must be a clean absolute path: {target}");
    }
    let host = root.join(target.trim_start_matches('/'));
    let host = host
        .canonicalize()
        .with_context(|| format!("resolving {}", host.display()))?;
    let root = root
        .canonicalize()
        .with_context(|| format!("resolving {}", root.display()))?;
    if !host.starts_with(&root) {
        bail!("entry target escapes the alcove: {target}");
    }
    let policy = policy::load_root(&root, package)?;
    let mut writable: Vec<PathBuf> = Vec::new();
    for path in &policy.write {
        match path {
            BindPath::Home => {
                if let Some(home) = std::env::var_os("HOME") {
                    writable.push(PathBuf::from(home));
                }
            }
            BindPath::Pwd => {
                if let Ok(cwd) = std::env::current_dir() {
                    writable.push(cwd);
                }
            }
            BindPath::Literal(value) => writable.push(PathBuf::from(value)),
        }
    }
    let mut readable: Vec<PathBuf> = Vec::new();
    for path in &policy.read {
        match path {
            BindPath::Home => {
                if let Some(home) = std::env::var_os("HOME") {
                    readable.push(PathBuf::from(home));
                }
            }
            BindPath::Pwd => {
                if let Ok(cwd) = std::env::current_dir() {
                    readable.push(cwd);
                }
            }
            BindPath::Literal(value) => readable.push(PathBuf::from(value)),
        }
    }
    let temporary = tempfile::Builder::new()
        .prefix("portalis-")
        .tempdir_in(std::env::temp_dir())
        .context("creating the sandbox temporary directory")?;
    let temporary_path = temporary.path().to_path_buf();
    writable.push(temporary_path.clone());

    let ruleset =
        crate::landlock::Ruleset::for_alcove(&root, &writable, &readable, policy.network)?;
    let filter = if policy.network {
        None
    } else {
        Some(crate::util::process::socket_filter()?)
    };
    let mut command = Command::new(&host);
    command.args(args).env("TMPDIR", &temporary_path);
    // Safety: the closure only calls async-signal-safe libc functions and the
    // ruleset/filter were built before the fork.
    unsafe {
        command.pre_exec(crate::util::process::alcove_child_setup(
            Some(ruleset.raw_fd()),
            filter,
        ));
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("running {}", host.display()))?;
    let status = child.wait().context("waiting for the sandboxed command")?;
    drop(temporary);
    if let Some(code) = status.code() {
        if code != 0 {
            std::process::exit(code);
        }
    } else {
        bail!("the sandboxed command ended without an exit status");
    }
    Ok(())
}
