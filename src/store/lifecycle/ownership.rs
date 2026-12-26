//! Lifecycle stage ownership and host toolchain helpers.

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub(super) fn relax_stage_ownership(
    stage_root: &Path,
) -> Result<Vec<(std::path::PathBuf, u32, u32)>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    fn walk(directory: &Path, saved: &mut Vec<(std::path::PathBuf, u32, u32)>) -> Result<()> {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.uid() != 0 {
                saved.push((path.clone(), metadata.uid(), metadata.gid()));
                let c_path = CString::new(path.as_os_str().as_bytes())?;
                if unsafe { libc::lchown(c_path.as_ptr(), 0, metadata.gid()) } != 0 {
                    anyhow::bail!(
                        "cannot prepare staged ownership for scripts at {}: {}",
                        path.display(),
                        std::io::Error::last_os_error()
                    );
                }
            }
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                walk(&path, saved)?;
            }
        }
        Ok(())
    }
    let mut saved = Vec::new();
    if unsafe { libc::geteuid() } == 0 {
        walk(stage_root, &mut saved)?;
    }
    Ok(saved)
}

pub(super) fn ensure_stage_parent_confined(stage_root: &Path, path: &Path) -> Result<()> {
    let root = fs::canonicalize(stage_root)
        .with_context(|| format!("resolving stage root {}", stage_root.display()))?;
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("staged path has no parent: {}", path.display()))?;
    let canonical_parent = fs::canonicalize(parent)
        .with_context(|| format!("resolving staged parent {}", parent.display()))?;
    if !canonical_parent.starts_with(&root) {
        anyhow::bail!(
            "staged ownership path {} escapes the stage root through a symlink",
            path.display()
        );
    }
    Ok(())
}

pub(super) fn restore_stage_ownership(
    stage_root: &Path,
    saved: &[(std::path::PathBuf, u32, u32)],
) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    for (path, uid, gid) in saved {
        if fs::symlink_metadata(path).is_err() {
            continue;
        }
        if ensure_stage_parent_confined(stage_root, path).is_err() {
            continue;
        }
        let c_path = CString::new(path.as_os_str().as_bytes())?;
        if unsafe { libc::lchown(c_path.as_ptr(), *uid, *gid) } != 0 {
            anyhow::bail!(
                "cannot restore staged ownership after script at {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
    }
    Ok(())
}

pub(super) fn add_bind(args: &mut Vec<String>, source: &Path, target: &str, read_only: bool) {
    crate::util::bwrap::dir(args, target.to_string());
    let source = source.to_string_lossy().to_string();
    if read_only {
        crate::util::bwrap::ro_bind(args, source, target.to_string());
    } else {
        crate::util::bwrap::bind(args, source, target.to_string());
    }
}

pub(super) fn identity_database(
    stage_root: &Path,
    target: &str,
    host_path: &str,
) -> Result<String> {
    let stage = crate::store::store_text::read_store_text(stage_root, target)?.unwrap_or_default();
    let host = fs::read_to_string(host_path).unwrap_or_default();
    match (stage.trim().is_empty(), host.trim().is_empty()) {
        (true, _) => Ok(host),
        (false, true) => Ok(stage),
        (false, false) => Ok(format!("{stage}\n{host}")),
    }
}

pub(super) fn lookup_id(entries: &str, name: &str, id_index: usize) -> Option<u32> {
    if let Ok(value) = name.parse::<u32>() {
        return Some(value);
    }
    for line in entries.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.first().copied() == Some(name) {
            return fields.get(id_index).and_then(|value| value.parse().ok());
        }
    }
    None
}

pub(super) fn resolve_ownership(
    action: &str,
    spec: &str,
    passwd: &str,
    group: &str,
) -> Result<(Option<u32>, Option<u32>)> {
    if action == "g" {
        let gid = lookup_id(group, spec, 2)
            .ok_or_else(|| anyhow::anyhow!("package script referenced unknown group {spec}"))?;
        return Ok((None, Some(gid)));
    }
    let (owner_spec, group_spec) = match spec.split_once(':') {
        Some((owner, group)) => (owner, Some(group)),
        None => (spec, None),
    };
    let owner_entry = if owner_spec.is_empty() {
        None
    } else {
        let uid = lookup_id(passwd, owner_spec, 2).ok_or_else(|| {
            anyhow::anyhow!("package script referenced unknown user {owner_spec}")
        })?;
        let primary_gid = lookup_id(passwd, owner_spec, 3);
        Some((uid, primary_gid))
    };
    let uid = owner_entry.map(|(uid, _)| uid);
    let gid = match group_spec {
        Some("") => owner_entry.and_then(|(_, gid)| gid),
        Some(name) => Some(
            lookup_id(group, name, 2)
                .ok_or_else(|| anyhow::anyhow!("package script referenced unknown group {name}"))?,
        ),
        None => None,
    };
    if uid.is_none() && gid.is_none() {
        anyhow::bail!("package script requested an empty chown specification");
    }
    Ok((uid, gid))
}

pub(super) fn apply_ownership(
    path: &Path,
    uid: Option<u32>,
    gid: Option<u32>,
    recursive: bool,
) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    let apply = |target: &Path| -> Result<()> {
        std::os::unix::fs::lchown(target, uid, gid)
            .with_context(|| format!("setting ownership on {}", target.display()))
    };
    apply(path)?;
    if recursive && metadata.is_dir() && !metadata.file_type().is_symlink() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            apply_ownership(&entry.path(), uid, gid, true)?;
        }
    }
    Ok(())
}

pub(super) fn host_multiarch() -> Option<String> {
    let candidate = match std::env::consts::ARCH {
        "x86_64" => "x86_64-linux-gnu",
        "aarch64" => "aarch64-linux-gnu",
        "arm" => "arm-linux-gnueabihf",
        _ => return None,
    };
    if Path::new(&format!("/lib/{candidate}")).is_dir()
        || Path::new(&format!("/usr/lib/{candidate}")).is_dir()
    {
        return Some(candidate.to_string());
    }
    None
}

pub(super) fn host_perl_directories() -> Vec<(String, String)> {
    let mut dirs = Vec::new();
    if Path::new("/usr/share/perl").is_dir() {
        dirs.push((
            "/usr/share/perl".to_string(),
            "/host-tools/share/perl".to_string(),
        ));
    }
    if Path::new("/usr/share/perl5").is_dir() {
        dirs.push((
            "/usr/share/perl5".to_string(),
            "/host-tools/share/perl5".to_string(),
        ));
    }
    if let Some(multiarch) = host_multiarch() {
        for component in ["perl-base", "perl5", "perl"] {
            let host = format!("/usr/lib/{multiarch}/{component}");
            if Path::new(&host).is_dir() {
                dirs.push((host, format!("/host-tools/lib/{multiarch}/{component}")));
            }
        }
    }
    dirs
}

pub(super) fn multiarch_dirs() -> Vec<&'static str> {
    let mut dirs = Vec::new();
    match std::env::consts::ARCH {
        "x86_64" => dirs.push("x86_64-linux-gnu"),
        "aarch64" => dirs.push("aarch64-linux-gnu"),
        "arm" => dirs.push("arm-linux-gnueabihf"),
        _ => {}
    }
    dirs
}

pub(super) struct HostLoader {
    pub(super) source: PathBuf,
    pub(super) target: String,
}

pub(super) fn host_loader(multiarch: &[&str]) -> Option<HostLoader> {
    let mut candidates: Vec<(PathBuf, String)> = Vec::new();
    for arch in multiarch {
        let name = match *arch {
            "x86_64-linux-gnu" => "ld-linux-x86-64.so.2",
            "aarch64-linux-gnu" => "ld-linux-aarch64.so.1",
            "arm-linux-gnueabihf" => "ld-linux-armhf.so.3",
            _ => continue,
        };
        let direct = PathBuf::from(format!("/lib/{name}"));
        let libdir = PathBuf::from(format!("/usr/lib/{arch}/{name}"));
        let source = if direct.exists() {
            direct.canonicalize().ok()?
        } else if libdir.exists() {
            libdir.canonicalize().ok()?
        } else {
            continue;
        };
        let target = if Path::new("/lib64").exists() && *arch == "x86_64-linux-gnu" {
            format!("/lib64/{name}")
        } else {
            format!("/lib/{name}")
        };
        candidates.push((source, target));
    }
    candidates
        .into_iter()
        .next()
        .map(|(source, target)| HostLoader { source, target })
}

pub(super) fn interpreter_path(interpreter: Option<&str>) -> Result<String> {
    let Some(line) = interpreter else {
        return Ok("/host-tools/bin/sh".to_string());
    };
    let line = line.trim();
    let line = line.strip_prefix("#!").unwrap_or(line);
    let mut words = line.split_whitespace();
    let Some(first) = words.next() else {
        return Ok("/host-tools/bin/sh".to_string());
    };
    let program = if first == "/usr/bin/env" {
        words.find(|word| !word.starts_with('-')).unwrap_or("sh")
    } else {
        first
    };
    match program {
        "sh" | "/bin/sh" | "/usr/bin/sh" | "dash" | "/bin/dash" | "/usr/bin/dash" => {
            Ok("/host-tools/bin/sh".to_string())
        }
        "bash" | "/bin/bash" | "/usr/bin/bash" => Ok("/host-tools/bin/bash".to_string()),
        other => {
            let name = Path::new(other)
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or(other);
            if Path::new(&format!("/usr/bin/{name}")).is_file()
                || Path::new(&format!("/usr/sbin/{name}")).is_file()
            {
                Ok(format!("/host-tools/bin/{name}"))
            } else {
                bail!("unsupported package script interpreter: {other}")
            }
        }
    }
}
