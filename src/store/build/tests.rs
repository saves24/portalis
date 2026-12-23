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
        _constraint: Option<&crate::store::depends::VersionConstraint>,
    ) -> Result<Option<crate::store::host::HostPackage>> {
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
fn builds_a_store_root() {
    let work = tempfile::tempdir().unwrap();
    let archive = build_deb(work.path(), b"#!/bin/sh\nexit 0\n");
    let cas = CasStore::new(work.path().join("cas"));
    let root = work.path().join("root");
    let plan = build(&archive, &EmptyHost, &cas, &root, false).unwrap();
    assert_eq!(plan.metadata.name, "app");
    assert_eq!(
        fs::read(root.join("usr/bin/app")).unwrap(),
        b"#!/bin/sh\nexit 0\n"
    );
}
