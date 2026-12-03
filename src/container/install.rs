//! Persists a built container under the state directory.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::build;
use super::cas::CasStore;
use super::deb;
use super::host::HostIndex;
use super::layout;
use super::payload;
use super::plan::{self, ContainerPlan, PackageMetadata, PlanEntryKind, PlanEntryOrigin};
use super::policy::Policy;
use super::root;
use crate::paths::Paths;

pub(crate) struct Installed {
    pub(crate) id: String,
    pub(crate) plan: ContainerPlan,
    pub(crate) entry: Option<String>,
}

pub(crate) fn install(
    paths: &Paths,
    archive: &Path,
    host: &dyn HostIndex,
    optional: &[String],
) -> Result<Installed> {
    let input = crate::distro::copy_package(archive, "package.deb", false)?;
    let archive = input.archive.as_path();
    crate::util::set_limits(crate::util::default_limits(&paths.state_dir()));
    let archive_sha256 = crate::util::sha256_file(archive)
        .with_context(|| format!("hashing {}", archive.display()))?;
    let metadata = deb::read_metadata(archive)?;
    let id = layout::container_id(&metadata.name, &metadata.version, &archive_sha256);
    std::fs::create_dir_all(layout::containers(paths))
        .with_context(|| format!("creating {}", layout::containers(paths).display()))?;
    let staging = tempfile::TempDir::new_in(layout::containers(paths))
        .with_context(|| "creating a container staging directory")?;
    let cas = CasStore::new(layout::cas(paths));
    let plan = build::build(archive, host, &cas, &staging.path().join("root"), optional)?;
    let entry = find_entry(&plan);
    publish_container(paths, &staging, id, archive_sha256, plan, entry)
}

/// Writes the manifest, publishes the staging directory, and installs the
/// entry launcher.
pub(crate) fn publish_container(
    paths: &Paths,
    staging: &tempfile::TempDir,
    id: String,
    archive_sha256: String,
    plan: ContainerPlan,
    entry: Option<String>,
) -> Result<Installed> {
    let entry_path = paths.under_path(Path::new(&format!("/usr/local/bin/{}", plan.metadata.name)));
    let entry_exists = read_optional_entry(&entry_path)?.is_some();
    layout::write_manifest_at(
        &staging.path().join("manifest.json"),
        &id,
        archive_sha256,
        entry.clone(),
        &plan,
    )?;
    fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o755))
        .with_context(|| format!("setting permissions on {}", staging.path().display()))?;
    let destination = layout::directory(paths, &id);
    ensure_container_destination_absent(&destination)?;
    std::fs::rename(staging.path(), &destination)
        .with_context(|| format!("publishing {}", destination.display()))?;
    if let Err(error) = crate::util::sync_dir(&layout::containers(paths)) {
        return Err(rollback_published_error(paths, &destination, error.into()));
    }
    if let Some(target) = &entry {
        let short = layout::short_id(&id);
        let qualified = layout::qualified_launcher(paths, &plan.metadata.name, short);
        if let Err(error) = write_entry_pair(
            &qualified,
            &entry_path,
            &plan.metadata.name,
            &layout::root(paths, &id),
            target,
            &Policy::default(),
            !entry_exists,
        ) {
            return Err(rollback_published_error(paths, &destination, error));
        }
    }
    Ok(Installed { id, plan, entry })
}

pub(crate) fn finish_plan(
    paths: &Paths,
    metadata: &PackageMetadata,
    archive_sha256: String,
    host: &dyn HostIndex,
    payload_root: &Path,
    add_links: impl FnOnce(&mut ContainerPlan) -> Result<()>,
) -> Result<Installed> {
    let id = layout::container_id(&metadata.name, &metadata.version, &archive_sha256);
    std::fs::create_dir_all(layout::containers(paths))
        .with_context(|| format!("creating {}", layout::containers(paths).display()))?;
    let staging = tempfile::TempDir::new_in(layout::containers(paths))
        .with_context(|| "creating a container staging directory")?;
    let cas = CasStore::new(layout::cas(paths));
    let mut plan = plan::build_plan(metadata, host, &cas)?;
    if !plan.is_complete() {
        let missing = plan
            .missing
            .iter()
            .map(|item| format!("{} (required by {})", item.package, item.required_by))
            .collect::<Vec<_>>()
            .join(", ");
        bail!("missing host dependencies: {missing}");
    }
    let roots = payload::add_payload_root(&mut plan, payload_root, &cas)?;
    let missing = plan.retain_elf_closure(&roots, &[])?;
    if !missing.is_empty() {
        bail!("missing shared libraries: {}", missing.join(", "));
    }
    add_links(&mut plan)?;
    root::assemble(&plan, &cas, &staging.path().join("root"))?;
    let entry = find_entry(&plan);
    publish_container(paths, &staging, id, archive_sha256, plan, entry)
}

pub(crate) fn ensure_container_destination_absent(destination: &Path) -> Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(_) => bail!("container already exists: {}", destination.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", destination.display())),
    }
}

pub(crate) fn rollback_published_error(
    paths: &Paths,
    destination: &Path,
    cause: anyhow::Error,
) -> anyhow::Error {
    let rollback = (|| -> Result<()> {
        fs::remove_dir_all(destination)
            .with_context(|| format!("removing staged container {}", destination.display()))?;
        crate::util::sync_dir(&layout::containers(paths))
            .with_context(|| format!("syncing {}", layout::containers(paths).display()))?;
        Ok(())
    })();
    match rollback {
        Ok(()) => cause,
        Err(rollback) => anyhow::anyhow!(
            "container publication failed: {cause:#}; rollback of {} failed: {rollback:#}",
            destination.display()
        ),
    }
}

pub(crate) fn find_entry(plan: &ContainerPlan) -> Option<String> {
    let mut fallback = None;
    for entry in &plan.entries {
        if entry.origin != PlanEntryOrigin::Package
            || !matches!(
                entry.kind,
                PlanEntryKind::File { .. } | PlanEntryKind::Symlink { .. }
            )
            || entry.mode & 0o111 == 0
        {
            continue;
        }
        if !(entry.target.starts_with("/usr/bin/")
            || entry.target.starts_with("/bin/")
            || entry.target.starts_with("/usr/local/bin/"))
        {
            continue;
        }
        let Some(name) = Path::new(&entry.target).file_name() else {
            continue;
        };
        if name.to_string_lossy() == plan.metadata.name {
            return Some(entry.target.clone());
        }
        if fallback.is_none() {
            fallback = Some(entry.target.clone());
        }
    }
    fallback
}

pub(crate) fn write_entry_with_policy(
    entry: &Path,
    name: &str,
    root: &Path,
    target: &str,
    policy: &Policy,
) -> Result<()> {
    let Some(parent) = entry.parent() else {
        bail!("entry path has no parent: {}", entry.display());
    };
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let container = root
        .parent()
        .and_then(Path::file_name)
        .and_then(|id| id.to_str())
        .ok_or_else(|| anyhow::anyhow!("container root has no UTF-8 id: {}", root.display()))?;
    let body = crate::container::launcher::script(container, name, root, target, policy)?;
    let temporary = entry.with_extension(format!("{}.tmp", std::process::id()));
    let mut created = false;
    let result = (|| -> Result<()> {
        let mut file = crate::util::create_private(&temporary)?;
        created = true;
        use std::io::Write;
        file.write_all(body.as_bytes())
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("flushing {}", temporary.display()))?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))
            .with_context(|| format!("setting permissions on {}", temporary.display()))?;
        fs::rename(&temporary, entry).with_context(|| format!("publishing {}", entry.display()))?;
        crate::util::sync_dir(parent).with_context(|| format!("syncing {}", parent.display()))?;
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub(crate) fn read_optional_entry(entry: &Path) -> Result<Option<Vec<u8>>> {
    match crate::util::read_regular_nofollow(entry) {
        Ok(body) => Ok(Some(body)),
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            Ok(None)
        }
        Err(error) => Err(error).with_context(|| format!("reading {}", entry.display())),
    }
}

pub(crate) fn restore_entry(entry: &Path, content: Option<&[u8]>) -> Result<()> {
    match content {
        Some(content) => {
            let parent = entry
                .parent()
                .ok_or_else(|| anyhow::anyhow!("entry path has no parent: {}", entry.display()))?;
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
            let temporary = entry.with_extension(format!("{}.rollback", std::process::id()));
            let mut created = false;
            let result = (|| -> Result<()> {
                let mut file = crate::util::create_private(&temporary)?;
                created = true;
                use std::io::Write;
                file.write_all(content)
                    .with_context(|| format!("writing {}", temporary.display()))?;
                file.sync_all()
                    .with_context(|| format!("flushing {}", temporary.display()))?;
                fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))?;
                fs::rename(&temporary, entry)
                    .with_context(|| format!("restoring {}", entry.display()))?;
                crate::util::sync_dir(parent)
                    .with_context(|| format!("syncing {}", parent.display()))?;
                Ok(())
            })();
            if result.is_err() && created {
                let _ = fs::remove_file(&temporary);
            }
            result
        }
        None => match fs::remove_file(entry) {
            Ok(()) => {
                if let Some(parent) = entry.parent() {
                    crate::util::sync_dir(parent)?;
                }
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("removing {}", entry.display())),
        },
    }
}

pub(crate) fn write_entry_pair(
    qualified: &Path,
    bare: &Path,
    name: &str,
    root: &Path,
    target: &str,
    policy: &Policy,
    activate_bare: bool,
) -> Result<()> {
    let old_qualified = read_optional_entry(qualified)?;
    let old_bare = if activate_bare {
        read_optional_entry(bare)?
    } else {
        None
    };
    if let Err(error) = write_entry_with_policy(qualified, name, root, target, policy) {
        if let Err(rollback) = restore_entry(qualified, old_qualified.as_deref()) {
            return Err(anyhow::anyhow!(
                "writing {} failed: {error:#}; restoring it failed: {rollback:#}",
                qualified.display()
            ));
        }
        return Err(error);
    }
    if activate_bare {
        if let Err(error) = write_entry_with_policy(bare, name, root, target, policy) {
            let rollback_qualified = restore_entry(qualified, old_qualified.as_deref());
            let rollback_bare = restore_entry(bare, old_bare.as_deref());
            if let (Err(qualified_error), Err(bare_error)) = (&rollback_qualified, &rollback_bare) {
                return Err(anyhow::anyhow!(
                    "writing {} failed: {error:#}; restoring both launchers failed: {qualified_error:#}; {bare_error:#}",
                    bare.display()
                ));
            }
            if let Err(rollback) = rollback_qualified {
                return Err(anyhow::anyhow!(
                    "writing {} failed: {error:#}; restoring {} failed: {rollback:#}",
                    bare.display(),
                    qualified.display()
                ));
            }
            if let Err(rollback) = rollback_bare {
                return Err(anyhow::anyhow!(
                    "writing {} failed: {error:#}; restoring {} failed: {rollback:#}",
                    bare.display(),
                    bare.display()
                ));
            }
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::host::HostPackage;
    use crate::container::layout;
    use crate::container::plan::PackageMetadata;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::Command;

    struct EmptyHost;

    impl HostIndex for EmptyHost {
        fn package(
            &self,
            _name: &str,
            _constraint: Option<&crate::container::depends::VersionConstraint>,
        ) -> Result<Option<HostPackage>> {
            Ok(None)
        }
    }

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
        let binary = package.join("usr/bin/app");
        fs::write(&binary, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        let deb = work.join("app.deb");
        let status = Command::new("dpkg-deb")
            .arg("--build")
            .arg(&package)
            .arg(&deb)
            .status()
            .unwrap();
        assert!(status.success());
        deb
    }

    #[test]
    fn publishes_a_container_and_manifest() {
        let work = tempfile::tempdir().unwrap();
        let archive = build_deb(work.path());
        let paths = Paths::at(work.path());
        let installed = install(&paths, &archive, &EmptyHost, &[]).unwrap();
        let plan = &installed.plan;
        let id = &installed.id;
        assert_eq!(
            id,
            &layout::container_id(
                &plan.metadata.name,
                &plan.metadata.version,
                &crate::util::sha256_file(&archive).unwrap()
            )
        );
        assert!(layout::root(&paths, id).join("usr/bin/app").is_file());
        assert_eq!(
            fs::metadata(layout::directory(&paths, id))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        let qualified = layout::qualified_launcher(&paths, "app", layout::short_id(id));
        assert!(qualified.is_file());
        assert!(paths.under_path(Path::new("/usr/local/bin/app")).is_file());
        let launcher =
            fs::read_to_string(paths.under_path(Path::new("/usr/local/bin/app"))).unwrap();
        assert!(launcher.contains(&format!("# portalis-container-id={id}")));
        let manifest = layout::read_manifest(&paths, id).unwrap();
        assert_eq!(manifest.plan.metadata.name, "app");
        assert_eq!(manifest.entry.as_deref(), Some("/usr/bin/app"));
        assert_eq!(
            manifest.archive_sha256,
            crate::util::sha256_file(&archive).unwrap()
        );
        assert_eq!(
            plan.metadata,
            PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            }
        );
        assert_eq!(installed.entry.as_deref(), Some("/usr/bin/app"));
        let entry = paths.under_path(Path::new("/usr/local/bin/app"));
        crate::container::remove::remove(&paths, &layout::selector("app", id)).unwrap();
        assert!(!layout::root(&paths, id).exists());
        assert!(!entry.exists());
        assert!(!qualified.exists());
        assert!(layout::read_manifest(&paths, id).is_err());
    }

    #[test]
    fn finds_a_symlinked_entry() {
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![crate::container::plan::PlanEntry {
                source: PathBuf::from("/nonexistent"),
                target: "/usr/bin/app".into(),
                mode: 0o777,
                kind: PlanEntryKind::Symlink {
                    target: "/opt/app".into(),
                },
                origin: PlanEntryOrigin::Package,
            }],
            missing: Vec::new(),
        };
        assert_eq!(find_entry(&plan).as_deref(), Some("/usr/bin/app"));
    }
}
