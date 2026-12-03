//! Arch Linux package archive support.
//!
//! An Arch package is a tar archive whose root contains `.PKGINFO` next to the
//! payload. The payload is extracted through the same safe tar reader used for
//! Debian data archives.

use anyhow::{bail, Context, Result};
use std::os::unix::process::CommandExt;
use std::path::Path;

use crate::container::plan::PackageMetadata;

const SUFFIXES: [&str; 5] = [
    ".pkg.tar.zst",
    ".pkg.tar.xz",
    ".pkg.tar.gz",
    ".pkg.tar.bz2",
    ".pkg.tar",
];

pub(crate) fn is_package(archive: &Path) -> bool {
    let Some(name) = archive.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
}

/// Verifies the detached `.sig` next to an Arch package against the pacman
/// keyring. Arch packages do not carry an embedded signature.
pub(crate) fn verify_signature(archive: &Path) -> Result<()> {
    let mut sig = archive.as_os_str().to_os_string();
    sig.push(".sig");
    let sig = std::path::PathBuf::from(sig);
    if !sig.is_file() {
        bail!("Arch package has no detached signature: {}", sig.display());
    }
    let Some(program) = crate::util::trusted_program("gpg") else {
        bail!("gpg is not available; cannot verify Arch package signatures");
    };
    let output = {
        let mut command = std::process::Command::new(program);
        command
            .env_clear()
            .env("LC_ALL", "C")
            .args([
                "--homedir",
                "/etc/pacman.d/gnupg",
                "--no-permission-warning",
                "--batch",
                "--no-tty",
                "--status-fd",
                "1",
                "--verify",
            ])
            .arg(&sig)
            .arg(archive);
        // Safety: the closure only changes this child between fork and exec.
        unsafe {
            command.pre_exec(crate::util::apply_limits);
        }
        crate::util::require_single_threaded()?;
        command
            .output()
            .with_context(|| "running gpg signature verification")?
    };
    let status_text = String::from_utf8_lossy(&output.stdout);
    let status: Vec<&str> = status_text.lines().collect();
    let valid = status
        .iter()
        .any(|line| line.starts_with("[GNUPG:] VALIDSIG "));
    let trusted = status.iter().any(|line| {
        line.starts_with("[GNUPG:] TRUST_FULLY ") || line.starts_with("[GNUPG:] TRUST_ULTIMATE ")
    });
    let revoked = status.iter().any(|line| {
        line.starts_with("[GNUPG:] REVKEYSIG ")
            || line.starts_with("[GNUPG:] EXPKEYSIG ")
            || line.starts_with("[GNUPG:] KEYREVOKED ")
    });
    if !output.status.success() || !valid || !trusted || revoked {
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        bail!(
            "Arch package signature verification failed for {}: {}",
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
            "depend" => match crate::distro::pacman::parse_dependency(value) {
                Some(dependency) => depends.push(dependency),
                None => bail!("invalid Arch dependency: {value:?}"),
            },
            _ => {}
        }
    }
    let name = name.ok_or_else(|| anyhow::anyhow!(".PKGINFO has no pkgname"))?;
    let version = version.ok_or_else(|| anyhow::anyhow!(".PKGINFO has no pkgver"))?;
    if !crate::recipe::valid_package_name(&name) {
        bail!("invalid Arch package name: {name:?}");
    }
    if version.is_empty() || version.chars().any(char::is_control) {
        bail!("invalid Arch package version");
    }
    Ok(PackageMetadata {
        name,
        version,
        depends,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_arch_suffixes() {
        assert!(is_package(Path::new("app-1.0-1-x86_64.pkg.tar.zst")));
        assert!(is_package(Path::new("app.pkg.tar")));
        assert!(!is_package(Path::new("app.deb")));
        assert!(!is_package(Path::new("app.tar.gz")));
    }

    #[test]
    fn parses_pkginfo_dependencies() {
        let metadata = parse_pkginfo(
            "# generated\npkgname = app\npkgver = 1.2-3\ndepend = glibc\ndepend = libfoo>=2\n",
        )
        .unwrap();
        assert_eq!(metadata.name, "app");
        assert_eq!(metadata.version, "1.2-3");
        assert_eq!(metadata.depends.len(), 2);
        assert_eq!(
            metadata.depends[1].alternatives[0]
                .constraint
                .as_ref()
                .unwrap()
                .version,
            "2"
        );
    }

    #[test]
    fn rejects_missing_fields() {
        assert!(parse_pkginfo("pkgver = 1\n").is_err());
        assert!(parse_pkginfo("pkgname = app\n").is_err());
    }
}
