//! Verifying files materialized inside application containers.
//!
//! Container manifests already carry the plan and its file digests. This
//! module checks those manifests without creating a second database; it is
//! the container counterpart to the host package verifier.

use anyhow::Result;
use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::container::layout;
use crate::container::permission_data::PermissionSet;
use crate::container::plan::{ContainerPlan, PlanEntry, PlanEntryKind};
use crate::paths::Paths;

fn target_path(root: &Path, entry: &PlanEntry) -> Option<PathBuf> {
    let target = Path::new(&entry.target);
    let relative = target.strip_prefix("/").ok()?;
    if relative.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return None;
    }
    Some(root.join(relative))
}

fn normalized_target(target: &str) -> Option<String> {
    let path = Path::new(target);
    if !path.is_absolute() {
        return None;
    }
    let mut normalized = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => normalized.push(name),
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(normalized.to_string_lossy().into_owned())
}

fn check_entry(path: &Path, entry: &PlanEntry) -> Result<Option<String>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Some(format!("{} is missing", path.display())));
        }
        Err(error) => {
            return Ok(Some(format!(
                "{} could not be inspected: {error}",
                path.display()
            )));
        }
    };
    if !matches!(entry.kind, PlanEntryKind::Symlink { .. }) {
        let actual = metadata.mode() & 0o7777;
        let expected = entry.mode & 0o7777;
        if actual != expected {
            return Ok(Some(format!(
                "{} has mode {:o}, manifest requires {:o}",
                path.display(),
                actual,
                expected
            )));
        }
    }
    match &entry.kind {
        PlanEntryKind::File { sha256 } => {
            if !metadata.file_type().is_file() {
                return Ok(Some(format!("{} is not a regular file", path.display())));
            }
            match crate::util::sha256_file(path) {
                Ok(actual) if actual.eq_ignore_ascii_case(sha256) => Ok(None),
                Ok(actual) => Ok(Some(format!(
                    "{} has sha256 {actual}, manifest requires {sha256}",
                    path.display()
                ))),
                Err(error) => Ok(Some(format!(
                    "{} could not be hashed: {error}",
                    path.display()
                ))),
            }
        }
        PlanEntryKind::Symlink { target } => {
            if !metadata.file_type().is_symlink() {
                return Ok(Some(format!("{} is not a symbolic link", path.display())));
            }
            match std::fs::read_link(path) {
                Ok(actual) if actual == Path::new(target) => Ok(None),
                Ok(actual) => Ok(Some(format!(
                    "{} points to {}, manifest requires {}",
                    path.display(),
                    actual.display(),
                    target
                ))),
                Err(error) => Ok(Some(format!(
                    "{} could not be read: {error}",
                    path.display()
                ))),
            }
        }
        PlanEntryKind::Directory => {
            if metadata.file_type().is_dir() {
                Ok(None)
            } else {
                Ok(Some(format!("{} is not a directory", path.display())))
            }
        }
    }
}

fn expected_targets(plan: &ContainerPlan) -> BTreeSet<String> {
    let mut expected = BTreeSet::new();
    for entry in &plan.entries {
        let Some(target) = normalized_target(&entry.target) else {
            continue;
        };
        let mut current = PathBuf::from("/");
        for component in Path::new(&target).components() {
            if let Component::Normal(name) = component {
                current.push(name);
                expected.insert(current.to_string_lossy().into_owned());
            }
        }
    }
    expected
}

fn extra_files(root: &Path, plan: &ContainerPlan, permissions: &PermissionSet) -> usize {
    let mut expected = expected_targets(plan);
    if root.join("etc/os-release").exists() {
        expected.insert("/etc".into());
    }
    let writable: Vec<PathBuf> = permissions.writable_paths().map(PathBuf::from).collect();
    let mut problems = 0usize;
    let walker = walkdir::WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            let relative = entry.path().strip_prefix(root).unwrap_or(Path::new(""));
            relative != Path::new("etc/os-release")
                && !crate::container::plan::is_runtime_path(relative)
        });
    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                crate::say!("CONTAINER could not inspect {}: {error}", root.display());
                problems += 1;
                continue;
            }
        };
        if entry.depth() == 0 {
            continue;
        }
        let relative = entry.path().strip_prefix(root).unwrap_or(Path::new(""));
        let Some(target) = normalized_target(&format!("/{}", relative.to_string_lossy())) else {
            continue;
        };
        if expected.contains(&target) {
            continue;
        }
        let target_path = Path::new(&target);
        if writable
            .iter()
            .any(|writable| target_path.starts_with(writable) || writable.starts_with(target_path))
        {
            continue;
        }
        let kind = if entry.file_type().is_dir() {
            "unrecorded directory"
        } else {
            "unrecorded file"
        };
        crate::say!(
            "CONTAINER {} has an {kind}: {target}",
            root.parent()
                .and_then(Path::file_name)
                .and_then(|name| name.to_str())
                .unwrap_or("?")
        );
        problems += 1;
    }
    problems
}

/// Checks every file, directory and symlink recorded by every container
/// manifest, including mode and type changes, and reports unrecorded files
/// outside the runtime-data directories.
pub(crate) fn verify(paths: &Paths) -> Result<usize> {
    let containers = layout::list_entries(paths)?;
    let mut problems = 0usize;
    for container in &containers {
        let root = layout::root(paths, &container.id);
        for entry in &container.manifest.plan.entries {
            let Some(path) = target_path(&root, entry) else {
                crate::say!(
                    "CONTAINER {} has an invalid target {}",
                    container.id,
                    entry.target
                );
                problems += 1;
                continue;
            };
            if let Some(problem) = check_entry(&path, entry)? {
                crate::say!("CONTAINER {}: {problem}", container.id);
                problems += 1;
            }
        }
        problems += extra_files(
            &root,
            &container.manifest.plan,
            &container.manifest.permissions,
        );
    }
    Ok(problems)
}

#[cfg(test)]
mod tests {
    use super::verify;
    use crate::container::layout;
    use crate::container::permission_data::{PathAccess, PermissionSet};
    use crate::container::plan::{
        ContainerPlan, PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin,
    };
    use crate::paths::Paths;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn fixture() -> (tempfile::TempDir, Paths, String) {
        let work = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(work.path());
        paths.ensure_layout().expect("layout");
        let archive_sha256 = "a".repeat(64);
        let id = layout::container_id("app", "1", &archive_sha256);
        let root = layout::root(&paths, &id);
        fs::create_dir_all(root.join("usr/bin")).expect("root");
        fs::set_permissions(root.join("usr"), fs::Permissions::from_mode(0o755)).expect("usr mode");
        fs::set_permissions(root.join("usr/bin"), fs::Permissions::from_mode(0o755))
            .expect("bin mode");
        fs::write(root.join("usr/bin/app"), b"payload").expect("payload");
        fs::set_permissions(root.join("usr/bin/app"), fs::Permissions::from_mode(0o755))
            .expect("app mode");
        std::os::unix::fs::symlink("app", root.join("usr/bin/app-link")).expect("symlink");
        let sha256 = crate::util::sha256_file(&root.join("usr/bin/app")).expect("digest");
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![
                PlanEntry {
                    source: PathBuf::new(),
                    target: "/usr".into(),
                    mode: 0o755,
                    kind: PlanEntryKind::Directory,
                    origin: PlanEntryOrigin::Package,
                },
                PlanEntry {
                    source: PathBuf::new(),
                    target: "/usr/bin".into(),
                    mode: 0o755,
                    kind: PlanEntryKind::Directory,
                    origin: PlanEntryOrigin::Package,
                },
                PlanEntry {
                    source: PathBuf::new(),
                    target: "/usr/bin/app".into(),
                    mode: 0o755,
                    kind: PlanEntryKind::File { sha256 },
                    origin: PlanEntryOrigin::Package,
                },
                PlanEntry {
                    source: PathBuf::new(),
                    target: "/usr/bin/app-link".into(),
                    mode: 0o777,
                    kind: PlanEntryKind::Symlink {
                        target: "app".into(),
                    },
                    origin: PlanEntryOrigin::Package,
                },
            ],
            missing: Vec::new(),
        };
        layout::write_manifest(
            &paths,
            &id,
            &layout::Manifest {
                id: id.clone(),
                archive_sha256,
                entry: Some("/usr/bin/app".into()),
                plan,
                permissions: PermissionSet::default(),
            },
        )
        .expect("manifest");
        (work, paths, id)
    }

    #[test]
    fn a_clean_container_has_no_problems() {
        let (_work, paths, _id) = fixture();
        assert_eq!(verify(&paths).expect("verify"), 0);
    }

    #[test]
    fn a_changed_file_is_reported() {
        let (_work, paths, id) = fixture();
        fs::write(layout::root(&paths, &id).join("usr/bin/app"), b"changed").expect("tamper");
        assert!(verify(&paths).expect("verify") >= 1);
    }

    #[test]
    fn a_missing_file_is_reported() {
        let (_work, paths, id) = fixture();
        fs::remove_file(layout::root(&paths, &id).join("usr/bin/app")).expect("remove");
        assert!(verify(&paths).expect("verify") >= 1);
    }

    #[test]
    fn a_mode_change_is_reported() {
        let (_work, paths, id) = fixture();
        fs::set_permissions(
            layout::root(&paths, &id).join("usr/bin/app"),
            fs::Permissions::from_mode(0o644),
        )
        .expect("chmod");
        assert!(verify(&paths).expect("verify") >= 1);
    }

    #[test]
    fn a_changed_symlink_target_is_reported() {
        let (_work, paths, id) = fixture();
        let root = layout::root(&paths, &id);
        fs::remove_file(root.join("usr/bin/app-link")).expect("remove link");
        std::os::unix::fs::symlink("other", root.join("usr/bin/app-link")).expect("relink");
        assert!(verify(&paths).expect("verify") >= 1);
    }

    #[test]
    fn an_unrecorded_file_outside_runtime_paths_is_reported() {
        let (_work, paths, id) = fixture();
        fs::write(
            layout::root(&paths, &id).join("usr/bin/backdoor"),
            b"unexpected",
        )
        .expect("extra");
        assert!(verify(&paths).expect("verify") >= 1);
    }

    #[test]
    fn an_unrecorded_directory_is_reported() {
        let (_work, paths, id) = fixture();
        fs::create_dir(layout::root(&paths, &id).join("usr/bin/extra")).expect("extra dir");
        assert!(verify(&paths).expect("verify") >= 1);
    }

    #[test]
    fn an_unrecorded_etc_file_is_reported() {
        let (_work, paths, id) = fixture();
        let root = layout::root(&paths, &id);
        fs::create_dir_all(root.join("etc")).expect("etc");
        fs::write(root.join("etc/ld.so.preload"), b"/tmp/evil.so\n").expect("extra");
        assert!(verify(&paths).expect("verify") >= 1);
    }

    #[test]
    fn the_os_release_placeholder_is_not_reported() {
        let (_work, paths, id) = fixture();
        let root = layout::root(&paths, &id);
        fs::create_dir_all(root.join("etc")).expect("etc");
        fs::write(root.join("etc/os-release"), b"NAME=test\n").expect("os-release");
        assert_eq!(verify(&paths).expect("verify"), 0);
    }

    #[test]
    fn declared_writable_data_is_not_reported() {
        let (_work, paths, id) = fixture();
        let mut manifest = layout::read_manifest(&paths, &id).expect("manifest");
        manifest.permissions.paths.insert(
            "/opt/appcache".into(),
            PathAccess {
                read: true,
                write: true,
            },
        );
        layout::write_manifest(&paths, &id, &manifest).expect("manifest");
        let root = layout::root(&paths, &id);
        fs::create_dir_all(root.join("opt/appcache")).expect("cache directory");
        fs::write(root.join("opt/appcache/data"), b"runtime").expect("cache data");
        assert_eq!(verify(&paths).expect("verify"), 0);
    }

    #[test]
    fn runtime_data_is_not_reported_as_tampering() {
        let (_work, paths, id) = fixture();
        let root = layout::root(&paths, &id);
        fs::create_dir_all(root.join("var/cache")).expect("runtime directory");
        fs::write(root.join("var/cache/data"), b"runtime").expect("runtime data");
        fs::create_dir_all(root.join("tmp")).expect("tmp directory");
        fs::write(root.join("tmp/socket"), b"runtime").expect("runtime socket data");
        assert_eq!(verify(&paths).expect("verify"), 0);
    }
}
