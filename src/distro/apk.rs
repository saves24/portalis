//! Alpine Linux package database adapter.

use anyhow::{bail, Context, Result};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

use crate::container::depends::{Dependency, VersionConstraint, VersionOp};
use crate::container::host::{HostIndex, HostPackage};
use crate::container::plan::PackageMetadata;
use crate::distro::dependency::{build_dependency, split_version};

pub(crate) struct ApkHost;

/// Alpine packages are gzip-compressed tar archives carrying `.PKGINFO`.
pub(crate) fn is_package(archive: &Path) -> bool {
    archive
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(".apk"))
}

/// Verifies an Alpine package against the host APK keyring before reading its
/// metadata or payload.
pub(crate) fn verify_signature(archive: &Path) -> Result<()> {
    let Some(program) = crate::util::trusted_program("apk") else {
        bail!("apk is not available; cannot verify Alpine package signatures");
    };
    let output = {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("LC_ALL", "C")
            .arg("verify")
            .arg(archive);
        // Safety: the closure only changes this child between fork and exec.
        unsafe {
            command.pre_exec(crate::util::apply_limits);
        }
        crate::util::require_single_threaded()?;
        command.output().with_context(|| "running apk verify")?
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let ok = text.lines().any(|line| {
        let line = line.trim_end();
        line.ends_with(": OK") || line.ends_with(": 0 - OK")
    });
    if !output.status.success() || !ok {
        bail!(
            "Alpine package signature verification failed for {}: {}",
            archive.display(),
            text.trim()
        );
    }
    Ok(())
}

pub(crate) fn unpack(archive: &Path, destination: &Path) -> Result<()> {
    let mut source = std::fs::File::open(archive)
        .map_err(|error| anyhow::anyhow!("opening {}: {error}", archive.display()))?;
    let mut log = tempfile::tempfile()?;
    crate::archive::unpack_archive(&mut source, destination, None, &mut log)
}

pub(crate) fn parse_pkginfo(text: &str) -> Result<PackageMetadata> {
    let mut name = None;
    let mut version = None;
    let mut depends = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((field, value)) = line.split_once('=') else {
            continue;
        };
        let field = field.trim();
        let value = value.trim();
        match field {
            "pkgname" => name = Some(value.to_string()),
            "pkgver" => version = Some(value.to_string()),
            "depend" => {
                if let Some(dependency) = parse_dependency(value) {
                    depends.push(dependency);
                }
            }
            _ => {}
        }
    }
    let name = name.ok_or_else(|| anyhow::anyhow!(".PKGINFO has no pkgname"))?;
    let version = version.ok_or_else(|| anyhow::anyhow!(".PKGINFO has no pkgver"))?;
    if !crate::recipe::valid_package_name(&name) {
        bail!("invalid Alpine package name: {name:?}");
    }
    if version.is_empty() || version.chars().any(char::is_control) {
        bail!("invalid Alpine package version");
    }
    Ok(PackageMetadata {
        name,
        version,
        depends,
    })
}

/// One package record from `/lib/apk/db/installed`.
#[derive(Debug, Default, PartialEq, Eq)]
struct InstalledPackage {
    name: String,
    version: String,
    depends: Vec<Dependency>,
    files: Vec<PathBuf>,
}

fn parse_installed(text: &str) -> Result<Vec<InstalledPackage>> {
    let mut packages = Vec::new();
    let mut current: Option<InstalledPackage> = None;
    let mut directory = String::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            if let Some(package) = current.take() {
                if package.name.is_empty() || package.version.is_empty() {
                    bail!("an Alpine package record has no name or version");
                }
                packages.push(package);
            }
            directory.clear();
            continue;
        }
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        let package = current.get_or_insert_with(InstalledPackage::default);
        match field {
            "P" => package.name = value.trim().to_string(),
            "V" => package.version = value.trim().to_string(),
            "D" => {
                for token in value.split_whitespace() {
                    if let Some(dependency) = parse_dependency(token) {
                        package.depends.push(dependency);
                    }
                }
            }
            "F" => {
                directory = value.trim().trim_matches('/').to_string();
            }
            "R" => {
                let path = if directory.is_empty() {
                    value.trim().to_string()
                } else {
                    format!("{}/{}", directory, value.trim())
                };
                if !path.is_empty() {
                    package.files.push(PathBuf::from(format!("/{path}")));
                }
            }
            _ => {}
        }
    }
    if let Some(package) = current {
        if package.name.is_empty() || package.version.is_empty() {
            bail!("an Alpine package record has no name or version");
        }
        packages.push(package);
    }
    Ok(packages)
}

impl ApkHost {
    pub(crate) fn new() -> Self {
        Self
    }

    fn query(arguments: &[&str]) -> Result<std::process::Output> {
        let Some(path) = crate::util::trusted_program("apk") else {
            bail!("apk is not available");
        };
        Command::new(path)
            .env_clear()
            .env("LC_ALL", "C")
            .args(arguments)
            .output()
            .with_context(|| "running apk")
    }

    fn version_matches(version: &str, constraint: &VersionConstraint) -> Result<bool> {
        let output = Self::query(&["version", "-t", version, &constraint.version])?;
        if !output.status.success() {
            bail!(
                "apk version -t failed for {version} and {}",
                constraint.version
            );
        }
        let comparison = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(match constraint.op {
            VersionOp::StrictlyBefore => comparison == "<",
            VersionOp::BeforeOrEqual => comparison == "<" || comparison == "=",
            VersionOp::Exactly => comparison == "=",
            VersionOp::AfterOrEqual => comparison == ">" || comparison == "=",
            VersionOp::StrictlyAfter => comparison == ">",
        })
    }

    fn account(&self, name: &str) -> Result<Option<InstalledPackage>> {
        let text = std::fs::read_to_string("/lib/apk/db/installed")
            .with_context(|| "reading /lib/apk/db/installed")?;
        Ok(parse_installed(&text)?
            .into_iter()
            .find(|package| package.name == name))
    }
}

impl HostIndex for ApkHost {
    fn package(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        crate::container::depends::validate_package(name)?;
        let Some(account) = self.account(name)? else {
            return Ok(None);
        };
        if let Some(constraint) = constraint {
            if !Self::version_matches(&account.version, constraint)? {
                return Ok(None);
            }
        }
        Ok(Some(HostPackage {
            name: account.name,
            version: account.version,
            depends: account.depends,
            files: account.files,
        }))
    }

    fn libraries(&self) -> Result<Vec<PathBuf>> {
        crate::container::host::host_libraries()
    }
}

pub(crate) fn parse_dependency(text: &str) -> Option<Dependency> {
    let text = text.trim();
    if text.is_empty()
        || text.starts_with('/')
        || text.starts_with("so:")
        || text.starts_with("cmd:")
        || text.starts_with("pc:")
    {
        return None;
    }
    let (package, operator, version) = split_version(text);
    build_dependency(package, operator, version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_apk_suffix() {
        assert!(is_package(Path::new("hello-1.0-r0.apk")));
        assert!(!is_package(Path::new("hello.pkg.tar.zst")));
    }

    #[test]
    fn parses_pkginfo_dependencies() {
        let metadata = parse_pkginfo(
            "# generated\npkgname = hello\npkgver = 1.0-r0\ndepend = so:libc.musl-x86_64.so.1\ndepend = busybox\n",
        )
        .unwrap();
        assert_eq!(metadata.name, "hello");
        assert_eq!(metadata.version, "1.0-r0");
        assert_eq!(metadata.depends.len(), 1);
        assert_eq!(metadata.depends[0].alternatives[0].package, "busybox");
    }

    #[test]
    fn rejects_missing_pkginfo_fields() {
        assert!(parse_pkginfo("pkgver = 1\n").is_err());
        assert!(parse_pkginfo("pkgname = app\n").is_err());
    }

    #[test]
    fn parses_installed_records() {
        let packages = parse_installed(
            "P:app\nV:1.2-r0\nD:so:libc.musl-x86_64.so.1 busybox cmd:sh\nF:usr/bin\nR:app\n\n",
        )
        .unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "app");
        assert_eq!(packages[0].version, "1.2-r0");
        assert_eq!(packages[0].depends.len(), 1);
        assert_eq!(packages[0].depends[0].alternatives[0].package, "busybox");
        assert_eq!(packages[0].files, vec![PathBuf::from("/usr/bin/app")]);
    }

    #[test]
    fn parses_version_constraints() {
        let dependency = parse_dependency("libfoo>=2").unwrap();
        assert_eq!(
            dependency.alternatives[0].constraint.as_ref().unwrap().op,
            VersionOp::AfterOrEqual
        );
    }

    #[test]
    fn ignores_unknown_provider_prefixes() {
        assert!(parse_dependency("so:libssl.so.3").is_none());
        assert!(parse_dependency("busybox").is_some());
    }
}
