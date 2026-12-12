//! RPM package database adapter.

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::container::depends::{Dependency, VersionConstraint, VersionOp};
use crate::container::host::{HostIndex, HostPackage};
use crate::container::plan::PackageMetadata;
use crate::distro::dependency::{build_dependency, split_version};

pub(crate) struct RpmHost;

#[derive(Debug, Clone)]
pub(crate) struct RpmPackage {
    pub(crate) metadata: PackageMetadata,
    pub(crate) payload_offset: u64,
    pub(crate) payload_compressor: Option<String>,
}

#[derive(Debug)]
struct Header {
    entries: BTreeMap<u32, HeaderEntry>,
    data: Vec<u8>,
}

#[derive(Debug)]
struct HeaderEntry {
    kind: u32,
    offset: u32,
    count: u32,
}

const RPM_LEAD: [u8; 4] = [0xed, 0xab, 0xee, 0xdb];
const RPM_HEADER: [u8; 4] = [0x8e, 0xad, 0xe8, 0x01];
const MAX_HEADER_DATA: usize = 64 * 1024 * 1024;
const TAG_NAME: u32 = 1000;
const TAG_VERSION: u32 = 1001;
const TAG_RELEASE: u32 = 1002;
const TAG_REQUIRENAME: u32 = 1049;
const TAG_REQUIREFLAGS: u32 = 1048;
const TAG_REQUIREVERSION: u32 = 1050;
const TAG_PAYLOADFORMAT: u32 = 1124;
const TAG_PAYLOADCOMPRESSOR: u32 = 1125;

pub(crate) fn is_package(archive: &Path) -> bool {
    archive
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(".rpm"))
}

/// Verifies an RPM against the host RPM keyring before its payload is
/// consumed. Returns `false` when no usable signature is present; callers
/// warn and continue unless the global policy explicitly requires signatures.
/// A signature that claims to be present but fails verification is still an
/// error.
pub(crate) fn verify_signature(archive: &Path) -> Result<bool> {
    let Some(program) = crate::util::trusted_program("rpmkeys") else {
        crate::util::warn(format_args!(
            "rpmkeys is not available; installing {} without signature verification",
            archive.display()
        ));
        return Ok(false);
    };
    let output = {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("LC_ALL", "C")
            .arg("--checksig")
            .arg(archive);
        // Safety: the closure only changes this child between fork and exec.
        unsafe {
            command.pre_exec(crate::util::apply_limits);
        }
        crate::util::require_single_threaded()?;
        command
            .output()
            .with_context(|| "running rpmkeys --checksig")?
    };
    let text = String::from_utf8_lossy(&output.stdout);
    if checksig_succeeded(&text) {
        return Ok(true);
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("not ok") {
        bail!(
            "RPM signature verification failed for {}: {}",
            archive.display(),
            text.trim()
        );
    }
    crate::util::warn(format_args!(
        "RPM package {} has no verified signature; continuing without signature verification",
        archive.display()
    ));
    Ok(false)
}

/// `rpmkeys --checksig` has used both `digests signatures OK` and
/// `Header ... Signature ...: OK` across rpm releases. Require a signature
/// marker in the line and an OK status, so an unsigned `digests OK` line is
/// not accepted.
fn checksig_succeeded(text: &str) -> bool {
    text.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        let Some((_, status)) = line.rsplit_once(": ") else {
            return false;
        };
        let status = status.trim().to_ascii_lowercase();
        lower.contains("signature") && status.contains("ok") && !status.contains("not ok")
    })
}

pub(crate) fn read_package(archive: &Path) -> Result<RpmPackage> {
    let mut file =
        std::fs::File::open(archive).with_context(|| format!("opening {}", archive.display()))?;
    let mut lead = [0u8; 96];
    file.read_exact(&mut lead)
        .with_context(|| format!("reading the RPM lead of {}", archive.display()))?;
    if lead[..4] != RPM_LEAD {
        bail!("{} is not an RPM package", archive.display());
    }
    let (_, signature_size) = read_header(&mut file)?;
    skip_alignment(&mut file, signature_size)?;
    let (header, _main_size) = read_header(&mut file)?;
    let payload_offset = file
        .stream_position()
        .with_context(|| format!("locating the payload of {}", archive.display()))?;
    let payload_format = header
        .string(TAG_PAYLOADFORMAT)
        .unwrap_or_else(|| "cpio".into());
    if payload_format != "cpio" {
        bail!("unsupported RPM payload format: {payload_format}");
    }
    let payload_compressor = header.string(TAG_PAYLOADCOMPRESSOR);
    let name = header
        .string(TAG_NAME)
        .ok_or_else(|| anyhow::anyhow!("RPM header has no NAME"))?;
    let version = header
        .string(TAG_VERSION)
        .ok_or_else(|| anyhow::anyhow!("RPM header has no VERSION"))?;
    let release = header.string(TAG_RELEASE).unwrap_or_default();
    if !crate::recipe::valid_package_name(&name) {
        bail!("invalid RPM package name: {name:?}");
    }
    let version = if release.is_empty() {
        version
    } else {
        format!("{version}-{release}")
    };
    if version.is_empty() || version.chars().any(char::is_control) {
        bail!("invalid RPM package version");
    }
    let names = header.string_array(TAG_REQUIRENAME).unwrap_or_default();
    let flags = header.int32_array(TAG_REQUIREFLAGS).unwrap_or_default();
    let versions = header.string_array(TAG_REQUIREVERSION).unwrap_or_default();
    let mut depends = Vec::new();
    for (index, name) in names.into_iter().enumerate() {
        let flag = flags.get(index).copied().unwrap_or(0);
        let version = versions.get(index).cloned().unwrap_or_default();
        let text = match (flag & 0x0e, version.is_empty()) {
            (_, true) => name,
            (0x02, false) => format!("{name} < {version}"),
            (0x04, false) => format!("{name} > {version}"),
            (0x08, false) => format!("{name} = {version}"),
            (0x06, false) => format!("{name} <> {version}"),
            (0x0a, false) => format!("{name} <= {version}"),
            (0x0c, false) => format!("{name} >= {version}"),
            _ => continue,
        };
        if let Some(dependency) = parse_require(&text) {
            depends.push(dependency);
        }
    }
    Ok(RpmPackage {
        metadata: PackageMetadata {
            name,
            version,
            depends,
        },
        payload_offset,
        payload_compressor,
    })
}

fn read_header(file: &mut std::fs::File) -> Result<(Header, u64)> {
    let mut fixed = [0u8; 16];
    file.read_exact(&mut fixed)?;
    if fixed[..4] != RPM_HEADER {
        bail!("RPM header has a bad magic");
    }
    let index_count = be32(&fixed[8..12]) as usize;
    let data_size = be32(&fixed[12..16]) as usize;
    if index_count > 1_000_000 || data_size > MAX_HEADER_DATA {
        bail!("RPM header is too large");
    }
    let mut index = vec![0u8; index_count.saturating_mul(16)];
    file.read_exact(&mut index)?;
    let mut data = vec![0u8; data_size];
    file.read_exact(&mut data)?;
    let mut entries = BTreeMap::new();
    for chunk in index.as_chunks::<16>().0 {
        let tag = be32(&chunk[0..4]);
        let kind = be32(&chunk[4..8]);
        let offset = be32(&chunk[8..12]);
        let count = be32(&chunk[12..16]);
        if offset as usize >= data.len() && data_size > 0 {
            bail!("RPM header entry points outside its data");
        }
        entries.insert(
            tag,
            HeaderEntry {
                kind,
                offset,
                count,
            },
        );
    }
    Ok((
        Header { entries, data },
        (16 + index_count * 16 + data_size) as u64,
    ))
}

fn skip_alignment(file: &mut std::fs::File, size: u64) -> Result<()> {
    let padding = (8 - size % 8) % 8;
    if padding > 0 {
        file.seek(SeekFrom::Current(padding as i64))?;
    }
    Ok(())
}

impl Header {
    fn string(&self, tag: u32) -> Option<String> {
        let entry = self.entries.get(&tag)?;
        if entry.kind != 6 {
            return None;
        }
        let start = entry.offset as usize;
        let rest = self.data.get(start..)?;
        let end = rest.iter().position(|byte| *byte == 0)?;
        String::from_utf8(rest[..end].to_vec()).ok()
    }

    fn string_array(&self, tag: u32) -> Option<Vec<String>> {
        let entry = self.entries.get(&tag)?;
        if entry.kind != 8 {
            return None;
        }
        let mut values = Vec::new();
        let mut offset = entry.offset as usize;
        for _ in 0..entry.count {
            let rest = self.data.get(offset..)?;
            let end = rest.iter().position(|byte| *byte == 0)?;
            values.push(String::from_utf8(rest[..end].to_vec()).ok()?);
            offset += end + 1;
        }
        Some(values)
    }

    fn int32_array(&self, tag: u32) -> Option<Vec<u32>> {
        let entry = self.entries.get(&tag)?;
        if entry.kind != 4 {
            return None;
        }
        let start = entry.offset as usize;
        let end = start.checked_add(entry.count as usize * 4)?;
        let data = self.data.get(start..end)?;
        Some(
            data.as_chunks::<4>()
                .0
                .iter()
                .map(|chunk| be32(chunk))
                .collect(),
        )
    }
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

impl RpmHost {
    pub(crate) fn new() -> Self {
        Self
    }

    fn query(arguments: &[&str]) -> Result<std::process::Output> {
        let Some(path) = crate::util::trusted_program("rpm") else {
            bail!("rpm is not available");
        };
        Command::new(path)
            .env_clear()
            .env("LC_ALL", "C")
            .args(arguments)
            .output()
            .with_context(|| "running rpm")
    }

    fn provider(name: &str) -> Result<Option<String>> {
        let output = Self::query(&["-q", "--qf", "%{NAME}\\n", "--whatprovides", "--", name])?;
        if !output.status.success() {
            return Ok(None);
        }
        let text = String::from_utf8_lossy(&output.stdout);
        Ok(text
            .lines()
            .find(|line| !line.trim().is_empty())
            .map(|line| line.trim().to_string()))
    }

    fn installed(name: &str) -> Result<Option<(String, String)>> {
        let output = Self::query(&[
            "-q",
            "--qf",
            "%{NAME}\\t%{VERSION}-%{RELEASE}\\n",
            "--",
            name,
        ])?;
        if !output.status.success() {
            if output.status.code() == Some(1) {
                return Ok(None);
            }
            bail!(
                "rpm -q failed for {name}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let line = text
            .lines()
            .find(|line| !line.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!("rpm -q returned no package for {name}"))?;
        let (package, version) = line
            .split_once('\t')
            .ok_or_else(|| anyhow::anyhow!("invalid rpm -q line: {line:?}"))?;
        Ok(Some((
            package.trim().to_string(),
            version.trim().to_string(),
        )))
    }

    fn version_matches(version: &str, constraint: &VersionConstraint) -> Result<bool> {
        // rpm's Lua interpreter has the same comparison primitive the
        // dependency solver uses; rpm --whatprovides accepts package names but
        // not the `name >= version` form used in Requires lines.
        if version.is_empty()
            || constraint.version.is_empty()
            || version.chars().any(|character| {
                !character.is_ascii_alphanumeric()
                    && !matches!(character, '.' | '_' | '+' | '~' | ':' | '-')
            })
            || constraint.version.chars().any(|character| {
                !character.is_ascii_alphanumeric()
                    && !matches!(character, '.' | '_' | '+' | '~' | ':' | '-')
            })
        {
            bail!("invalid RPM version constraint");
        }
        let expression = format!(
            "%{{lua: print(rpm.vercmp(\"{version}\", \"{}\"))}}",
            constraint.version
        );
        let output = Self::query(&["--eval", &expression])?;
        if !output.status.success() {
            bail!(
                "rpm version comparison failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let comparison: i32 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .with_context(|| "parsing rpm version comparison")?;
        Ok(match constraint.op {
            VersionOp::StrictlyBefore => comparison < 0,
            VersionOp::BeforeOrEqual => comparison <= 0,
            VersionOp::Exactly => comparison == 0,
            VersionOp::AfterOrEqual => comparison >= 0,
            VersionOp::StrictlyAfter => comparison > 0,
        })
    }

    fn files(name: &str) -> Result<Vec<PathBuf>> {
        let output = Self::query(&["-ql", "--", name])?;
        if !output.status.success() {
            bail!(
                "rpm -ql failed for {name}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let mut paths = Vec::new();
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if !line.starts_with('/') {
                continue;
            }
            let Ok(metadata) = std::fs::symlink_metadata(line) else {
                continue;
            };
            // Directories are recreated by root assembly; including them can
            // collide when two packages disagree about a shared directory.
            if !metadata.is_dir() {
                paths.push(PathBuf::from(line));
            }
        }
        Ok(paths)
    }

    fn dependencies(name: &str) -> Result<Vec<Dependency>> {
        let output = Self::query(&["-qR", "--", name])?;
        if !output.status.success() {
            bail!(
                "rpm -qR failed for {name}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(parse_requires(&String::from_utf8_lossy(&output.stdout)))
    }
}

impl HostIndex for RpmHost {
    fn package(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        crate::container::depends::validate_package(name)?;
        let Some((package, version)) = Self::installed(name)? else {
            if let Some(provider) = Self::provider(name)? {
                return self.package(&provider, None);
            }
            return Ok(None);
        };
        if let Some(constraint) = constraint {
            if !Self::version_matches(&version, constraint)? {
                return Ok(None);
            }
        }
        Ok(Some(HostPackage {
            name: package.clone(),
            version,
            depends: Self::dependencies(&package)?,
            files: Self::files(&package)?,
        }))
    }

    fn libraries(&self) -> Result<Vec<PathBuf>> {
        crate::container::host::host_libraries()
    }
}

pub(crate) fn parse_requires(text: &str) -> Vec<Dependency> {
    text.lines().filter_map(parse_require).collect()
}

fn parse_require(line: &str) -> Option<Dependency> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('/') || line.starts_with("rpmlib(") {
        return None;
    }
    if line.contains('(') {
        return None;
    }
    if line.starts_with("lib") && line.contains(".so") {
        return None;
    }
    let (package, operator, version) = split_version(line);
    build_dependency(package, operator, version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksig_requires_a_verified_signature() {
        assert!(checksig_succeeded("app.rpm: digests signatures OK"));
        assert!(checksig_succeeded(
            "app.rpm: Header V4 RSA/SHA256 Signature, key ID deadbeef: OK"
        ));
        assert!(!checksig_succeeded("app.rpm: digests OK"));
        assert!(!checksig_succeeded("app.rpm: digests SIGNATURES NOT OK"));
        assert!(!checksig_succeeded(
            "app.rpm: Header V4 RSA/SHA256 Signature, key ID deadbeef: NOT OK"
        ));
    }

    #[test]
    fn parses_requires_and_skips_non_packages() {
        let dependencies = parse_requires(
            "glibc >= 2.34\nlibc.so.6()(64bit)\nrpmlib(CompressedFileNames) <= 3.0.4-1\n/bin/sh\nfoo\n",
        );
        assert_eq!(dependencies.len(), 2);
        assert_eq!(dependencies[0].alternatives[0].package, "glibc");
        assert_eq!(dependencies[1].alternatives[0].package, "foo");
        assert_eq!(
            dependencies[0].alternatives[0]
                .constraint
                .as_ref()
                .unwrap()
                .op,
            VersionOp::AfterOrEqual
        );
    }

    #[test]
    fn parses_plain_requires() {
        let dependencies = parse_requires("bash\n");
        assert_eq!(dependencies.len(), 1);
        assert_eq!(dependencies[0].alternatives[0].package, "bash");
    }

    #[test]
    fn resolves_an_installed_rpm_when_the_database_exists() {
        if !std::path::Path::new("/var/lib/rpm").is_dir() {
            return;
        }
        let Some(rpm) = crate::util::trusted_program("rpm") else {
            return;
        };
        let Ok(output) = Command::new(rpm).args(["-q", "bash"]).output() else {
            return;
        };
        if !output.status.success() {
            return;
        }
        let package = RpmHost::new()
            .package("bash", None)
            .expect("rpm query")
            .expect("bash is installed");
        assert!(!package.files.is_empty());
        assert!(package
            .files
            .iter()
            .any(|path| path == std::path::Path::new("/usr/bin/bash")));
    }
}
