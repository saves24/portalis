//! Adds a package payload to a container plan.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

use super::cas::CasStore;
use super::plan::{ContainerPlan, PlanEntry, PlanEntryKind, PlanEntryOrigin};

pub(crate) fn add_package_payload(
    plan: &mut ContainerPlan,
    archive: &Path,
    cas: &CasStore,
) -> Result<Vec<PathBuf>> {
    let work = tempfile::tempdir().with_context(|| "creating a temporary payload directory")?;
    let payload_root = work.path().join("root");
    fs::create_dir(&payload_root)
        .with_context(|| format!("creating {}", payload_root.display()))?;
    extract_payload(archive, work.path(), &payload_root)?;
    add_payload_root(plan, &payload_root, cas)
}

/// Adds every entry below `payload_root` to the plan.
pub(crate) fn add_payload_root(
    plan: &mut ContainerPlan,
    payload_root: &Path,
    cas: &CasStore,
) -> Result<Vec<PathBuf>> {
    let mut roots = Vec::new();
    for entry in WalkDir::new(payload_root)
        .follow_links(false)
        .follow_root_links(false)
    {
        let entry = entry.with_context(|| format!("walking {}", payload_root.display()))?;
        let path = entry.path();
        if path == payload_root {
            continue;
        }
        let relative = path
            .strip_prefix(payload_root)
            .with_context(|| format!("taking a relative path for {}", path.display()))?;
        if relative.as_os_str().is_empty() {
            continue;
        }
        let target = format!(
            "/{}",
            relative
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("package path is not UTF-8: {}", path.display()))?
        );
        let metadata =
            fs::symlink_metadata(path).with_context(|| format!("reading {}", path.display()))?;
        let mode = metadata.permissions().mode();
        let (source, kind) = if metadata.is_dir() {
            (path.to_path_buf(), PlanEntryKind::Directory)
        } else if metadata.file_type().is_symlink() {
            let target =
                fs::read_link(path).with_context(|| format!("reading link {}", path.display()))?;
            (
                path.to_path_buf(),
                PlanEntryKind::Symlink {
                    target: target
                        .to_str()
                        .ok_or_else(|| {
                            anyhow::anyhow!("symlink target is not UTF-8: {}", path.display())
                        })?
                        .to_string(),
                },
            )
        } else if metadata.is_file() {
            let hash = cas.add_file(path)?;
            let source = cas.root().join(&hash);
            if crate::elf::is_elf(&source) {
                roots.push(PathBuf::from(&target));
            }
            (source, PlanEntryKind::File { sha256: hash })
        } else {
            bail!("unsupported package entry: {}", path.display());
        };
        plan.insert_entry(PlanEntry {
            source,
            target,
            host_path: None,
            mode,
            kind,
            origin: PlanEntryOrigin::Package,
        })?;
    }
    Ok(roots)
}

fn extract_payload(archive: &Path, work: &Path, destination: &Path) -> Result<()> {
    let payload = crate::distro::deb::data_member(archive, work)?
        .ok_or_else(|| anyhow::anyhow!("{} holds no data.tar member", archive.display()))?;
    crate::distro::deb::extract_member(&payload, destination)
        .with_context(|| format!("extracting the payload of {}", archive.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::plan::PackageMetadata;
    use std::io::Write;
    use std::process::Command;

    fn build_deb(work: &Path) -> PathBuf {
        let package = work.join("package");
        fs::create_dir_all(package.join("DEBIAN")).unwrap();
        let mut control = fs::File::create(package.join("DEBIAN/control")).unwrap();
        control
            .write_all(
                b"Package: app\nVersion: 1\nArchitecture: amd64\nMaintainer: test\nDescription: test\n",
            )
            .unwrap();
        fs::create_dir_all(package.join("usr/bin")).unwrap();
        fs::copy(
            std::env::current_exe().unwrap(),
            package.join("usr/bin/app"),
        )
        .unwrap();
        let deb = work.join("app.deb");
        let status = Command::new("dpkg-deb")
            .args([
                "--build",
                package.to_string_lossy().as_ref(),
                deb.to_string_lossy().as_ref(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        deb
    }

    #[test]
    fn adds_files_and_collects_elf_roots() {
        let work = tempfile::tempdir().unwrap();
        let archive = build_deb(work.path());
        let cas = CasStore::new(work.path().join("cas"));
        let mut plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: Vec::new(),
            missing: Vec::new(),
        };
        let roots = add_package_payload(&mut plan, &archive, &cas).unwrap();
        assert!(roots.iter().any(|root| root == Path::new("/usr/bin/app")));
        let entry = plan
            .entries
            .iter()
            .find(|entry| entry.target == "/usr/bin/app")
            .unwrap();
        match &entry.kind {
            PlanEntryKind::File { sha256 } => assert!(cas.root().join(sha256).is_file()),
            other => panic!("unexpected entry: {other:?}"),
        }
    }
}
