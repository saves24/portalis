//! Host package manager lookup for store dependency archives.

use crate::store::depends::{VersionConstraint, VersionOp};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Manager {
    Apt,
    Dnf,
    Pacman,
    Apk,
}

fn detect() -> Option<Manager> {
    if crate::util::trusted_program("apt-get").is_some()
        && Path::new("/var/lib/dpkg/status").is_file()
    {
        return Some(Manager::Apt);
    }
    if crate::distro::rpm::dnf_program().is_some() {
        return Some(Manager::Dnf);
    }
    if crate::util::trusted_program("pacman").is_some() {
        return Some(Manager::Pacman);
    }
    if crate::util::trusted_program("apk").is_some() {
        return Some(Manager::Apk);
    }
    None
}

fn apt_spec(package: &str, constraint: Option<&VersionConstraint>) -> String {
    match constraint {
        Some(constraint) if constraint.op == VersionOp::Exactly => {
            format!("{package}={}", constraint.version)
        }
        _ => package.to_string(),
    }
}

fn run(program: &str, arguments: &[String], destination: &Path) -> Result<()> {
    let Some(path) = crate::util::trusted_program(program) else {
        bail!("host package manager command {program} is not available");
    };
    let output = Command::new(path)
        .env_clear()
        .env("LC_ALL", "C")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .current_dir(destination)
        .args(arguments)
        .output()
        .with_context(|| format!("running {program}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!(
            "host package manager {program} failed to download dependencies: {}",
            if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            }
        );
    }
    Ok(())
}

pub(crate) fn download(
    package: &str,
    constraint: Option<&VersionConstraint>,
    destination: &Path,
) -> Result<Vec<PathBuf>> {
    if !destination.is_dir() {
        std::fs::create_dir_all(destination)
            .with_context(|| format!("creating download directory {}", destination.display()))?;
    }
    let Some(manager) = detect() else {
        bail!("no supported host package manager is available to download dependency {package}");
    };
    match manager {
        Manager::Apt => {
            let spec = apt_spec(package, constraint);
            let arguments = vec![
                "-y".into(),
                "--download-only".into(),
                "--reinstall".into(),
                "--no-install-recommends".into(),
                "-o".into(),
                format!("Dir::Cache::archives={}", destination.display()),
                "-o".into(),
                format!(
                    "Dir::Cache::pkgcache={}/pkgcache.bin",
                    destination.display()
                ),
                "-o".into(),
                format!(
                    "Dir::Cache::srcpkgcache={}/srcpkgcache.bin",
                    destination.display()
                ),
                "install".into(),
                spec,
            ];
            run("apt-get", &arguments, destination)?;
        }
        Manager::Dnf => {
            let Some(program) = crate::distro::rpm::dnf_program() else {
                bail!("no supported host package manager is available to download dependency {package}");
            };
            let arguments = vec![
                "download".into(),
                "--resolve".into(),
                "--destdir".into(),
                destination.to_string_lossy().to_string(),
                package.to_string(),
            ];
            run(program, &arguments, destination)?;
        }
        Manager::Pacman => {
            let arguments = vec![
                "-Sw".into(),
                "--noconfirm".into(),
                "--cachedir".into(),
                destination.to_string_lossy().to_string(),
                package.to_string(),
            ];
            run("pacman", &arguments, destination)?;
        }
        Manager::Apk => {
            let arguments = vec![
                "fetch".into(),
                "--recursive".into(),
                "--output".into(),
                destination.to_string_lossy().to_string(),
                package.to_string(),
            ];
            run("apk", &arguments, destination)?;
        }
    }
    let mut archives = Vec::new();
    for entry in walkdir::WalkDir::new(destination)
        .follow_links(false)
        .into_iter()
    {
        let entry = entry.with_context(|| format!("walking {}", destination.display()))?;
        if entry.file_type().is_file() {
            archives.push(entry.into_path());
        }
    }
    if archives.is_empty() {
        bail!("host package manager downloaded no archive for dependency {package}");
    }
    Ok(archives)
}

#[cfg(test)]
mod tests;
