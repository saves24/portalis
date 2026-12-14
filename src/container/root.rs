//! Assembles a container root from a plan and the CAS.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use super::cas::CasStore;
use super::plan::{ContainerPlan, PlanEntryKind};

pub(crate) fn assemble(plan: &ContainerPlan, cas: &CasStore, root: &Path) -> Result<()> {
    ensure_directory_tree(root)?;
    for entry in &plan.entries {
        let destination = destination(root, &entry.target)?;
        if let Some(parent) = destination.parent() {
            ensure_directory_tree(parent)?;
        }
        match &entry.kind {
            PlanEntryKind::Directory => {
                ensure_directory_tree(&destination)?;
                fs::set_permissions(&destination, fs::Permissions::from_mode(entry.mode))
                    .with_context(|| format!("setting permissions on {}", destination.display()))?;
            }
            PlanEntryKind::File { sha256 } => {
                ensure_destination_absent(&destination)?;
                let source = cas.root().join(sha256);
                if !source.is_file() {
                    bail!("CAS entry is missing: {}", source.display());
                }
                fs::copy(&source, &destination).with_context(|| {
                    format!("copying {} to {}", source.display(), destination.display())
                })?;
                fs::set_permissions(&destination, fs::Permissions::from_mode(entry.mode))
                    .with_context(|| format!("setting permissions on {}", destination.display()))?;
            }
            PlanEntryKind::Symlink { target } => {
                validate_link(&entry.target, target)?;
                ensure_destination_absent(&destination)?;
                symlink(target, &destination)
                    .with_context(|| format!("creating symlink {}", destination.display()))?;
            }
        }
    }
    Ok(())
}

fn validate_link(target_path: &str, target: &str) -> Result<()> {
    let path = Path::new(target_path);
    let top = target_path.trim_start_matches('/');
    if !top.contains('/') && matches!(top, "usr" | "etc" | "opt" | "srv") {
        bail!("container root would replace a system directory with a symlink: {target_path}");
    }
    if target.is_empty() || target == "/" {
        bail!("container symlink has an unsafe target: {target_path} -> {target}");
    }
    let mut resolved = if target.starts_with('/') {
        PathBuf::from("/")
    } else {
        path.parent().unwrap_or(Path::new("/")).to_path_buf()
    };
    for component in Path::new(target).components() {
        match component {
            Component::RootDir => resolved = PathBuf::from("/"),
            Component::CurDir => {}
            Component::Normal(name) => resolved.push(name),
            Component::ParentDir => {
                if !resolved.pop() {
                    bail!("container symlink climbs out of the root: {target_path} -> {target}");
                }
            }
            Component::Prefix(_) => {
                bail!("container symlink has an unsupported target: {target_path} -> {target}")
            }
        }
    }
    Ok(())
}

pub(crate) fn ensure_directory_tree(path: &Path) -> Result<()> {
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut current = PathBuf::from("/");
    for component in path.components() {
        let name = match component {
            Component::RootDir => continue,
            Component::Normal(name) => name,
            Component::CurDir => continue,
            Component::ParentDir => bail!("refusing parent component in {}", path.display()),
            Component::Prefix(_) => bail!("unsupported path prefix in {}", path.display()),
        };
        current.push(name);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!("refusing to traverse symlink {}", current.display());
            }
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => bail!("{} is not a directory", current.display()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match fs::create_dir(&current) {
                    Ok(()) => {}
                    Err(create) if create.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(create) => {
                        return Err(create)
                            .with_context(|| format!("creating {}", current.display()));
                    }
                }
                let metadata = fs::symlink_metadata(&current)
                    .with_context(|| format!("reading {}", current.display()))?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    bail!("refusing to traverse non-directory {}", current.display());
                }
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", current.display()))
            }
        }
    }
    Ok(())
}

fn ensure_destination_absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => bail!("container destination already exists: {}", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

fn destination(root: &Path, target: &str) -> Result<PathBuf> {
    let target = Path::new(target);
    if !target.is_absolute() {
        bail!("container target is not absolute: {}", target.display());
    }
    if target
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        bail!(
            "container target has an unsafe component: {}",
            target.display()
        );
    }
    let relative: PathBuf = target
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    if relative.as_os_str().is_empty() {
        bail!("container target is empty");
    }
    let destination = root.join(relative);
    if let Some(parent) = destination.parent() {
        ensure_directory_tree(parent)?;
    }
    Ok(destination)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::plan::{ContainerPlan, PackageMetadata, PlanEntry, PlanEntryOrigin};
    use std::io::Write;

    fn entry(target: &str, mode: u32, kind: PlanEntryKind) -> PlanEntry {
        PlanEntry {
            source: PathBuf::from("/nonexistent"),
            target: target.into(),
            host_path: None,
            mode,
            kind,
            origin: PlanEntryOrigin::Host,
        }
    }

    #[test]
    fn assembles_files_directories_and_symlinks() {
        let work = tempfile::tempdir().unwrap();
        let cas = CasStore::new(work.path().join("cas"));
        let source = work.path().join("source");
        let mut handle = fs::File::create(&source).unwrap();
        handle.write_all(b"payload").unwrap();
        let hash = cas.add_file(&source).unwrap();
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![
                entry("/usr", 0o755, PlanEntryKind::Directory),
                entry("/usr/bin", 0o755, PlanEntryKind::Directory),
                entry("/usr/bin/app", 0o755, PlanEntryKind::File { sha256: hash }),
                entry(
                    "/usr/bin/alias",
                    0o777,
                    PlanEntryKind::Symlink {
                        target: "app".into(),
                    },
                ),
            ],
            missing: Vec::new(),
        };
        let root = work.path().join("root");
        assemble(&plan, &cas, &root).unwrap();
        assert_eq!(fs::read(root.join("usr/bin/app")).unwrap(), b"payload");
        assert_eq!(
            fs::read_link(root.join("usr/bin/alias")).unwrap(),
            PathBuf::from("app")
        );
        assert!(root.join("usr/bin").is_dir());
    }

    #[test]
    fn rejects_a_parent_component() {
        let work = tempfile::tempdir().unwrap();
        let cas = CasStore::new(work.path().join("cas"));
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![entry("../escape", 0o755, PlanEntryKind::Directory)],
            missing: Vec::new(),
        };
        let root = work.path().join("root");
        assert!(assemble(&plan, &cas, &root).is_err());
    }

    #[test]
    fn refuses_symlinked_root_ancestors() {
        let work = tempfile::tempdir().unwrap();
        let outside = work.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let link = work.path().join("linked");
        symlink(&outside, &link).unwrap();
        let root = link.join("container-root");
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: Vec::new(),
            missing: Vec::new(),
        };
        let cas = CasStore::new(work.path().join("cas"));
        assert!(assemble(&plan, &cas, &root).is_err());
        assert!(!outside.join("container-root").exists());
    }

    #[test]
    fn refuses_a_top_level_system_symlink() {
        let work = tempfile::tempdir().unwrap();
        let cas = CasStore::new(work.path().join("cas"));
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![entry(
                "/etc",
                0o777,
                PlanEntryKind::Symlink {
                    target: "/etc".into(),
                },
            )],
            missing: Vec::new(),
        };
        let error = assemble(&plan, &cas, &work.path().join("root")).unwrap_err();
        assert!(format!("{error:#}").contains("system directory"));
    }

    #[test]
    fn refuses_a_symlink_target_that_climbs_out() {
        let work = tempfile::tempdir().unwrap();
        let cas = CasStore::new(work.path().join("cas"));
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![entry(
                "/usr/bin/foo",
                0o777,
                PlanEntryKind::Symlink {
                    target: "../../../../etc".into(),
                },
            )],
            missing: Vec::new(),
        };
        let error = assemble(&plan, &cas, &work.path().join("root")).unwrap_err();
        assert!(format!("{error:#}").contains("climbs out"));
    }
}
