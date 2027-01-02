//! GN build step and its staged-output helpers.

use crate::util;
use anyhow::{anyhow, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::dispatch::{parallel_jobs, BuildStep};

pub(super) fn run_gn(step: BuildStep<'_>) -> Result<()> {
    let BuildStep {
        recipe,
        srcdir,
        stage_s,
        prefix_s,
        envs,
        creds,
        policy,
        log,
        ..
    } = step;
    let output_dir = srcdir.join("out/Release");
    let out_text = output_dir.to_string_lossy().to_string();
    let mut gen_args = vec!["gen".to_string(), out_text.clone()];
    if !recipe.build.args.is_empty() {
        gen_args.push(format!("--args={}", recipe.build.args.join(" ")));
    }
    util::run_logged_as("gn", &gen_args, srcdir, log, envs, creds, Some(policy))?;
    util::run_logged_as(
        "ninja",
        &[
            "-C".to_string(),
            out_text.clone(),
            format!("-j{}", parallel_jobs()),
        ],
        srcdir,
        log,
        envs,
        creds,
        Some(policy),
    )?;
    let root = format!("{stage_s}{prefix_s}");
    fs::create_dir_all(&root).with_context(|| format!("creating {root}"))?;
    copy_gn_tree(&output_dir, Path::new(&root)).context("copying GN output into the stage")?;
    let package_name = &recipe.package.name;
    let entry = pick_gn_entry(Path::new(&root), package_name)
        .with_context(|| format!("picking an entry binary in {root}"))?;
    let bin_link_dir = format!("{stage_s}/usr/bin");
    fs::create_dir_all(&bin_link_dir).with_context(|| format!("creating {bin_link_dir}"))?;
    let link = Path::new(&bin_link_dir).join(package_name);
    if link.exists() || fs::symlink_metadata(&link).is_ok() {
        fs::remove_file(&link).with_context(|| format!("removing {}", link.display()))?;
    }
    std::os::unix::fs::symlink(format!("../lib/{package_name}/{entry}"), &link)
        .with_context(|| format!("linking {}", link.display()))?;
    Ok(())
}

/// Copies the GN output tree, skipping ninja intermediates.
fn copy_gn_tree(from: &Path, to: &Path) -> Result<()> {
    const SKIP_FILES: [&str; 6] = [
        ".ninja_log",
        ".ninja_deps",
        "build.ninja",
        "rules.ninja",
        "toolchain.ninja",
        "args.gn",
    ];
    let metadata =
        fs::symlink_metadata(from).with_context(|| format!("reading {}", from.display()))?;
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        let target = fs::read_link(from).with_context(|| format!("reading {}", from.display()))?;
        std::os::unix::fs::symlink(&target, to)
            .with_context(|| format!("linking {}", to.display()))?;
        return Ok(());
    }
    if file_type.is_dir() {
        fs::create_dir_all(to).with_context(|| format!("creating {}", to.display()))?;
        fs::set_permissions(to, metadata.permissions())
            .with_context(|| format!("setting permissions on {}", to.display()))?;
        for entry in fs::read_dir(from).with_context(|| format!("reading {}", from.display()))? {
            let entry = entry.with_context(|| format!("reading {}", from.display()))?;
            let name = entry.file_name().to_string_lossy().to_string();
            if SKIP_FILES.contains(&name.as_str()) || name.ends_with(".ninja") {
                continue;
            }
            if name == "obj" || name == "gen" {
                continue;
            }
            copy_gn_tree(&entry.path(), &to.join(&name))?;
        }
        return Ok(());
    }
    if file_type.is_file() {
        fs::copy(from, to)
            .with_context(|| format!("copying {} to {}", from.display(), to.display()))?;
        fs::set_permissions(to, metadata.permissions())
            .with_context(|| format!("setting permissions on {}", to.display()))?;
        return Ok(());
    }
    anyhow::bail!("unsupported file type at {}", from.display());
}

/// The entry binary in the staged root: the package name, then chrome, then
/// chromium, else the first executable file by name.
fn pick_gn_entry(root: &Path, package_name: &str) -> Result<String> {
    let is_executable = |path: &Path| -> bool {
        match fs::metadata(path) {
            Ok(metadata) => metadata.is_file() && metadata.permissions().mode() & 0o111 != 0,
            Err(_) => false,
        }
    };
    let preferred = [
        package_name.to_string(),
        "chrome".to_string(),
        "chromium".to_string(),
    ];
    for name in preferred {
        if is_executable(&root.join(&name)) {
            return Ok(name);
        }
    }
    let mut candidates: Vec<String> = Vec::new();
    for entry in fs::read_dir(root).with_context(|| format!("reading {}", root.display()))? {
        let entry = entry.with_context(|| format!("reading {}", root.display()))?;
        if is_executable(&entry.path()) {
            candidates.push(entry.file_name().to_string_lossy().to_string());
        }
    }
    candidates.sort();
    candidates
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no executable found in the GN output; cannot pick an entry binary"))
}
