//! Builds a container plan and its root from an archive.

use anyhow::{bail, Result};
use std::path::Path;

use super::cas::CasStore;
use super::deb;
use super::host::HostIndex;
use super::payload;
use super::plan::{self, ContainerPlan};
use super::root;

pub(crate) fn build(
    archive: &Path,
    host: &dyn HostIndex,
    cas: &CasStore,
    root_path: &Path,
    optional: &[String],
) -> Result<ContainerPlan> {
    let metadata = deb::read_metadata(archive)?;
    let mut plan = plan::build_plan(&metadata, host, cas)?;
    if !plan.is_complete() {
        let missing = plan
            .missing
            .iter()
            .map(|item| format!("{} (required by {})", item.package, item.required_by))
            .collect::<Vec<_>>()
            .join(", ");
        bail!("missing host dependencies: {missing}");
    }
    let roots = payload::add_package_payload(&mut plan, archive, cas)?;
    let missing = plan.retain_elf_closure(&roots, optional)?;
    if !missing.is_empty() {
        bail!("missing shared libraries: {}", missing.join(", "));
    }
    plan.unify_commands()?;
    root::assemble(&plan, cas, root_path)?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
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
        ) -> Result<Option<crate::container::host::HostPackage>> {
            Ok(None)
        }
    }

    fn build_deb(work: &Path, body: &[u8]) -> PathBuf {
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
        fs::write(&binary, body).unwrap();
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
    fn builds_a_container_root() {
        let work = tempfile::tempdir().unwrap();
        let archive = build_deb(work.path(), b"#!/bin/sh\nexit 0\n");
        let cas = CasStore::new(work.path().join("cas"));
        let root = work.path().join("root");
        let plan = build(&archive, &EmptyHost, &cas, &root, &[]).unwrap();
        assert_eq!(plan.metadata.name, "app");
        assert_eq!(
            fs::read(root.join("usr/bin/app")).unwrap(),
            b"#!/bin/sh\nexit 0\n"
        );
    }
}
