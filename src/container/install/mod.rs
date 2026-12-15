//! Persists a built container under the state directory.

use anyhow::{bail, Context, Result};
use std::path::Path;

use super::build;
use super::cas::CasStore;
use super::deb;
use super::host::HostIndex;
use super::layout;
use super::payload;
use super::plan::{self, ContainerPlan, PackageMetadata};
use super::root;
use crate::paths::Paths;

mod entries;
mod publish;
mod state;

pub(crate) use entries::{
    active_command_launchers, archived_command_launchers, command_bare_path, find_entry,
    is_portalis_launcher, logical_path, read_optional_entry, restore_entry,
    write_entry_with_policy,
};
pub(crate) use publish::{publish_container, recover_publish, rewrite_publish_references};
pub(crate) use state::preserve_container_state;
#[cfg(test)]
use publish::{create_publish_transaction, PublishJournal};

pub(crate) struct Installed {
    pub(crate) id: String,
    pub(crate) plan: ContainerPlan,
    pub(crate) entry: Option<String>,
    pub(crate) runtime_available: bool,
}


pub(crate) fn archive_metadata(archive: &Path) -> Result<PackageMetadata> {
    if crate::container::deb::is_deb(archive) {
        return crate::container::deb::read_metadata(archive);
    }
    if crate::container::arch::is_arch(archive) {
        return crate::container::arch::read_metadata(archive);
    }
    if crate::container::apk::is_apk(archive) {
        return crate::container::apk::read_metadata(archive);
    }
    if crate::container::rpm::is_rpm(archive) {
        return crate::container::rpm::read_metadata(archive);
    }
    bail!("not a recognized container archive: {}", archive.display())
}

pub(crate) fn install(
    paths: &Paths,
    archive: &Path,
    archive_sha256: &str,
    host: &dyn HostIndex,
    optional: &[String],
) -> Result<Installed> {
    let input = crate::distro::copy_package(archive, "package.deb", false)?;
    let archive = input.archive.as_path();
    crate::util::set_limits(crate::util::default_limits(&paths.state_dir()));
    let archive_sha256 = archive_sha256.to_string();
    let metadata = deb::read_metadata(archive)?;
    let id = layout::container_id(&metadata.name, &metadata.version, &archive_sha256);
    std::fs::create_dir_all(layout::containers(paths))
        .with_context(|| format!("creating {}", layout::containers(paths).display()))?;
    let staging = tempfile::TempDir::new_in(layout::containers(paths))
        .with_context(|| "creating a container staging directory")?;
    let cas = CasStore::new(layout::cas(paths));
    let plan = build::build(archive, host, &cas, &staging.path().join("root"), optional)?;
    let entry = find_entry(&plan);
    let installed = publish_container(paths, &staging, id, archive_sha256, plan, entry)?;
    gc_cas(paths);
    Ok(installed)
}

fn gc_cas(paths: &Paths) {
    if let Err(error) = super::cas::gc(paths) {
        crate::util::warn(format_args!("CAS entries were not reclaimed: {error:#}"));
    }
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
    plan.unify_commands()?;
    add_links(&mut plan)?;
    root::assemble(&plan, &cas, &staging.path().join("root"))?;
    let entry = find_entry(&plan);
    let installed = publish_container(paths, &staging, id, archive_sha256, plan, entry)?;
    gc_cas(paths);
    Ok(installed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::host::HostPackage;
    use crate::container::layout;
    use crate::container::plan::{PackageMetadata, PlanEntryKind, PlanEntryOrigin};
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
    fn recovery_does_not_replace_a_user_launcher() {
        let work = tempfile::tempdir().unwrap();
        let launcher = work.path().join("app");
        fs::write(&launcher, b"#!/bin/sh\n# user program\n").unwrap();
        let error = restore_entry(&launcher, Some(b"#!/bin/sh\n# moirse launcher\n"))
            .expect_err("recovery replaced a user file");
        assert!(format!("{error:#}").contains("not a Portalis launcher"));
        assert_eq!(fs::read(&launcher).unwrap(), b"#!/bin/sh\n# user program\n");
        let error = restore_entry(&launcher, None).expect_err("recovery removed a user file");
        assert!(format!("{error:#}").contains("not a Portalis launcher"));
        assert!(launcher.exists());
    }

    #[test]
    fn publishes_a_container_and_manifest() {
        let work = tempfile::tempdir().unwrap();
        let archive = build_deb(work.path());
        let paths = Paths::at(work.path());
        let digest = crate::util::sha256_file(&archive).unwrap();
        let installed = install(&paths, &archive, &digest, &EmptyHost, &[]).unwrap();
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
        assert!(paths.under_path(Path::new("/usr/bin/app")).is_file());
        let launcher =
            fs::read_to_string(paths.under_path(Path::new("/usr/bin/app"))).unwrap();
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
        let entry = paths.under_path(Path::new("/usr/bin/app"));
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
                host_path: None,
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

    #[test]
    fn recover_publish_rolls_back_an_uncommitted_transaction() {
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let id = "app-1-abc".to_string();
        let qualified = layout::qualified_launcher(&paths, "app", layout::short_id(&id));
        let bare = layout::bare_launcher(&paths, "app");
        let record = PublishJournal {
            committed: false,
            id: id.clone(),
            name: "app".into(),
            qualified: Some(b"#!/bin/sh\n# portalis-container-id=old\n".to_vec()),
            activate_bare: true,
            bare: None,
            bare_path: Some("/usr/local/bin/app".into()),
            active_path: None,
            archived_path: None,
            archived_id: None,
            archived_qualified: None,
            archived_manifest: None,
            launcher_backups: Vec::new(),
        };
        let transaction = create_publish_transaction(&paths, &record).unwrap();
        let destination = layout::directory(&paths, &id);
        fs::create_dir_all(destination.join("root")).unwrap();
        fs::create_dir_all(bare.parent().unwrap()).unwrap();
        fs::write(&qualified, b"#!/bin/sh\n# portalis-container-id=new\n").unwrap();
        fs::write(&bare, b"#!/bin/sh\n# portalis-container-id=new\n").unwrap();

        recover_publish(&paths).unwrap();

        assert!(!destination.exists());
        assert_eq!(
            fs::read(&qualified).unwrap(),
            b"#!/bin/sh\n# portalis-container-id=old\n"
        );
        assert!(!bare.exists(), "the new bare launcher survived rollback");
        assert!(!transaction.exists());
    }

    #[test]
    fn recover_publish_rolls_back_a_failed_first_install() {
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let id = "app-1-first".to_string();
        let qualified = layout::qualified_launcher(&paths, "app", layout::short_id(&id));
        let bare = layout::bare_launcher(&paths, "app");
        let record = PublishJournal {
            committed: false,
            id: id.clone(),
            name: "app".into(),
            qualified: None,
            activate_bare: true,
            bare: None,
            bare_path: Some("/usr/local/bin/app".into()),
            active_path: None,
            archived_path: None,
            archived_id: None,
            archived_qualified: None,
            archived_manifest: None,
            launcher_backups: Vec::new(),
        };
        let transaction = create_publish_transaction(&paths, &record).unwrap();
        let destination = layout::directory(&paths, &id);
        fs::create_dir_all(destination.join("root")).unwrap();
        fs::create_dir_all(bare.parent().unwrap()).unwrap();
        fs::write(&bare, b"#!/bin/sh\n# portalis-container-id=new\n").unwrap();

        recover_publish(&paths).unwrap();

        assert!(!destination.exists());
        assert!(!qualified.exists());
        assert!(!bare.exists());
        assert!(!transaction.exists());
    }

    #[test]
    fn recover_publish_keeps_a_committed_transaction() {
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let id = "app-1-def".to_string();
        let destination = layout::directory(&paths, &id);
        fs::create_dir_all(&destination).unwrap();
        let record = PublishJournal {
            committed: true,
            id,
            name: "app".into(),
            qualified: None,
            activate_bare: false,
            bare: None,
            bare_path: None,
            active_path: None,
            archived_path: None,
            archived_id: None,
            archived_qualified: None,
            archived_manifest: None,
            launcher_backups: Vec::new(),
        };
        let transaction = create_publish_transaction(&paths, &record).unwrap();

        recover_publish(&paths).unwrap();

        assert!(destination.exists());
        assert!(!transaction.exists());
    }
}
