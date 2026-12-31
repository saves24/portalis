//! RPM package types, header parsing and package metadata.

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use super::capabilities::parse_capability_text;
use super::dependency::{identity_capability_satisfied, parse_require};
use crate::store::depends::Dependency;
use crate::store::plan::PackageMetadata;

pub(crate) struct RpmHost;

#[derive(Debug, Clone)]
pub(crate) struct RpmPackage {
    pub(crate) metadata: PackageMetadata,
    pub(crate) provides: Vec<Dependency>,
    pub(crate) payload_offset: u64,
    pub(crate) payload_compressor: Option<String>,
    pub(crate) scripts: Vec<crate::store::lifecycle::LifecycleScript>,
    pub(crate) triggers: Vec<crate::store::lifecycle::TriggerDecl>,
    pub(crate) files: Vec<crate::archive::RpmPayloadFile>,
    pub(crate) file_capabilities: std::collections::BTreeMap<String, Vec<u8>>,
}

#[derive(Debug)]
pub(super) struct Header {
    pub(super) entries: BTreeMap<u32, HeaderEntry>,
    pub(super) data: Vec<u8>,
}

#[derive(Debug)]
pub(super) struct HeaderEntry {
    pub(super) kind: u32,
    pub(super) offset: u32,
    pub(super) count: u32,
}

pub(super) const RPM_LEAD: [u8; 4] = [0xed, 0xab, 0xee, 0xdb];
pub(super) const RPM_HEADER: [u8; 4] = [0x8e, 0xad, 0xe8, 0x01];
pub(super) const MAX_HEADER_DATA: usize = 64 * 1024 * 1024;
pub(super) const TAG_NAME: u32 = 1000;
pub(super) const TAG_VERSION: u32 = 1001;
pub(super) const TAG_RELEASE: u32 = 1002;
pub(super) const TAG_EPOCH: u32 = 1003;
pub(super) const TAG_REQUIRENAME: u32 = 1049;
pub(super) const TAG_REQUIREFLAGS: u32 = 1048;
pub(super) const TAG_REQUIREVERSION: u32 = 1050;
pub(super) const TAG_PROVIDENAME: u32 = 1047;
pub(super) const TAG_PROVIDEFLAGS: u32 = 1112;
pub(super) const TAG_PROVIDEVERSION: u32 = 1113;
pub(super) const TAG_PAYLOADFORMAT: u32 = 1124;
pub(super) const TAG_PAYLOADCOMPRESSOR: u32 = 1125;
pub(super) const TAG_FILESIZES: u32 = 1028;
pub(super) const TAG_FILEMODES: u32 = 1030;
pub(super) const TAG_FILEMTIMES: u32 = 1034;
pub(super) const TAG_FILELINKTOS: u32 = 1036;
pub(super) const TAG_FILEUSERNAME: u32 = 1039;
pub(super) const TAG_FILEGROUPNAME: u32 = 1040;
pub(super) const TAG_FILEDEVICES: u32 = 1095;
pub(super) const TAG_FILEINODES: u32 = 1096;
pub(super) const TAG_DIRINDEXES: u32 = 1116;
pub(super) const TAG_BASENAMES: u32 = 1117;
pub(super) const TAG_DIRNAMES: u32 = 1118;
pub(super) const TAG_LONGFILESIZES: u32 = 5008;
pub(super) const TAG_FILECAPS: u32 = 5010;
pub(super) const TAG_XATTRSDICT: u32 = 1186;
pub(super) const TAG_FILEXATTRSX: u32 = 1187;
pub(super) const TAG_RPMFORMAT: u32 = 5114;
pub(super) const TAG_PREIN: u32 = 1023;
pub(super) const TAG_POSTIN: u32 = 1024;
pub(super) const TAG_PREUN: u32 = 1025;
pub(super) const TAG_POSTUN: u32 = 1026;
pub(super) const TAG_PREINPROG: u32 = 1085;
pub(super) const TAG_POSTINPROG: u32 = 1086;
pub(super) const TAG_PREUNPROG: u32 = 1087;
pub(super) const TAG_POSTUNPROG: u32 = 1088;
pub(super) const TAG_TRIGGERSCRIPTS: u32 = 1065;
pub(super) const TAG_TRIGGERNAME: u32 = 1066;
pub(super) const TAG_TRIGGERVERSION: u32 = 1067;
pub(super) const TAG_TRIGGERFLAGS: u32 = 1068;
pub(super) const TAG_PRETRANS: u32 = 1151;
pub(super) const TAG_POSTTRANS: u32 = 1152;
pub(super) const TAG_PRETRANSPROG: u32 = 1153;
pub(super) const TAG_POSTTRANSPROG: u32 = 1154;

pub(crate) fn is_package(archive: &Path) -> bool {
    archive
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(".rpm"))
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
    let epoch = header
        .int32_array(TAG_EPOCH)
        .and_then(|values| values.first().copied())
        .unwrap_or(0);
    if crate::recipe::PackageName::parse(&name).is_err() {
        bail!("invalid RPM package name: {name:?}");
    }
    let version = if release.is_empty() {
        version
    } else {
        format!("{version}-{release}")
    };
    let version = if epoch > 0 {
        format!("{epoch}:{version}")
    } else {
        version
    };
    if version.is_empty()
        || version.contains('/')
        || version.contains('\\')
        || version.contains("..")
        || version
            .chars()
            .any(|character| char::is_control(character) || character.is_whitespace())
    {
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
    let provide_names = header.string_array(TAG_PROVIDENAME).unwrap_or_default();
    let provide_flags = header.int32_array(TAG_PROVIDEFLAGS).unwrap_or_default();
    let provide_versions = header.string_array(TAG_PROVIDEVERSION).unwrap_or_default();
    let mut provides = Vec::new();
    for (index, name) in provide_names.into_iter().enumerate() {
        let flag = provide_flags.get(index).copied().unwrap_or(0);
        let version = provide_versions.get(index).cloned().unwrap_or_default();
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
            provides.push(dependency);
        }
    }
    let mut scripts = Vec::new();
    for (name, tag, prog) in [
        ("pretrans", TAG_PRETRANS, TAG_PRETRANSPROG),
        ("pre", TAG_PREIN, TAG_PREINPROG),
        ("post", TAG_POSTIN, TAG_POSTINPROG),
        ("preun", TAG_PREUN, TAG_PREUNPROG),
        ("postun", TAG_POSTUN, TAG_POSTUNPROG),
        ("posttrans", TAG_POSTTRANS, TAG_POSTTRANSPROG),
    ] {
        if let Some(body) = header.string(tag) {
            let interpreter = header.string(prog).or_else(|| {
                header
                    .string_array(prog)
                    .and_then(|values| values.into_iter().next())
            });
            scripts.push(crate::store::lifecycle::LifecycleScript {
                name: name.to_string(),
                interpreter,
                body,
            });
        }
    }
    let mut triggers = Vec::new();
    let trigger_scripts = header.string_array(TAG_TRIGGERSCRIPTS).unwrap_or_default();
    let trigger_names = header.string_array(TAG_TRIGGERNAME).unwrap_or_default();
    let trigger_versions = header.string_array(TAG_TRIGGERVERSION).unwrap_or_default();
    let trigger_flags = header.int32_array(TAG_TRIGGERFLAGS).unwrap_or_default();
    for (index, body) in trigger_scripts.into_iter().enumerate() {
        let name = trigger_names
            .get(index)
            .cloned()
            .or_else(|| trigger_names.first().cloned())
            .unwrap_or_else(|| "*".to_string());
        let version = trigger_versions
            .get(index)
            .cloned()
            .or_else(|| trigger_versions.first().cloned());
        let flags = trigger_flags
            .get(index)
            .copied()
            .or_else(|| trigger_flags.first().copied())
            .unwrap_or(0);
        triggers.push(crate::store::lifecycle::TriggerDecl {
            kind: "rpm-trigger".to_string(),
            name,
            body: Some(body),
            operation: Some(format!("{flags}")),
            when: version,
            target: None,
        });
    }
    let mut interpreters = std::collections::BTreeSet::new();
    for shell in [
        "/bin/sh",
        "/bin/bash",
        "/bin/dash",
        "/usr/bin/sh",
        "/usr/bin/bash",
        "/usr/bin/dash",
        "/usr/bin/env",
    ] {
        interpreters.insert(shell.to_string());
    }
    for script in &scripts {
        if let Some(line) = script.interpreter.as_deref() {
            for word in line.split_whitespace() {
                if word.starts_with('/') {
                    interpreters.insert(word.to_string());
                }
            }
        }
    }
    let mut own_capabilities: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    own_capabilities.insert(name.clone());
    own_capabilities.insert(format!("config({name})"));
    for provide in &provides {
        for alternative in &provide.alternatives {
            own_capabilities.insert(alternative.package.clone());
        }
    }
    depends.retain(|dependency| {
        dependency.alternatives.iter().any(|alternative| {
            !interpreters.contains(&alternative.package)
                && !own_capabilities.contains(&alternative.package)
                && !identity_capability_satisfied(&alternative.package)
        })
    });
    let rpm_format = header
        .int32_array(TAG_RPMFORMAT)
        .and_then(|values| values.first().copied())
        .unwrap_or(0);
    let basenames = header.string_array(TAG_BASENAMES).unwrap_or_default();
    let mut files = Vec::new();
    if !basenames.is_empty() {
        let dirnames = header.string_array(TAG_DIRNAMES).unwrap_or_default();
        let dirindexes = header.int32_array(TAG_DIRINDEXES).unwrap_or_default();
        let modes = header.int16_array(TAG_FILEMODES).unwrap_or_default();
        let long_sizes = header.int64_array(TAG_LONGFILESIZES).unwrap_or_default();
        let sizes = header.int32_array(TAG_FILESIZES).unwrap_or_default();
        let mtimes = header.int32_array(TAG_FILEMTIMES).unwrap_or_default();
        let linktos = header.string_array(TAG_FILELINKTOS).unwrap_or_default();
        let usernames = header.string_array(TAG_FILEUSERNAME).unwrap_or_default();
        let groupnames = header.string_array(TAG_FILEGROUPNAME).unwrap_or_default();
        let inodes = header.int32_array(TAG_FILEINODES).unwrap_or_default();
        let devices = header.int32_array(TAG_FILEDEVICES).unwrap_or_default();
        let count = basenames.len();
        let complete = dirindexes.len() == count
            && modes.len() == count
            && mtimes.len() == count
            && linktos.len() == count
            && usernames.len() == count
            && groupnames.len() == count
            && inodes.len() == count
            && devices.len() == count
            && (long_sizes.len() == count || sizes.len() == count);
        if complete {
            for index in 0..count {
                let dir_index = dirindexes[index] as usize;
                let Some(dirname) = dirnames.get(dir_index) else {
                    if rpm_format == 6 {
                        bail!("RPM v6 file index points to a missing directory");
                    }
                    files.clear();
                    break;
                };
                let size = if long_sizes.len() == count {
                    long_sizes[index]
                } else {
                    sizes[index] as u64
                };
                let target = if linktos[index].is_empty() {
                    None
                } else {
                    Some(linktos[index].clone())
                };
                files.push(crate::archive::RpmPayloadFile {
                    path: format!("{}{}", dirname, basenames[index]),
                    mode: modes[index] as u32,
                    size,
                    mtime: mtimes[index],
                    link_target: target,
                    device: devices[index],
                    inode: inodes[index],
                    user: usernames[index].clone(),
                    group: groupnames[index].clone(),
                });
            }
        } else if rpm_format == 6 {
            bail!("RPM v6 header has inconsistent file metadata arrays");
        }
    }
    let file_capabilities = header.file_capabilities(&files)?;
    Ok(RpmPackage {
        metadata: PackageMetadata {
            name,
            version,
            depends,
        },
        provides,
        payload_offset,
        payload_compressor,
        scripts,
        triggers,
        files,
        file_capabilities,
    })
}

pub(super) fn read_header(file: &mut std::fs::File) -> Result<(Header, u64)> {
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

pub(super) fn skip_alignment(file: &mut std::fs::File, size: u64) -> Result<()> {
    let padding = (8 - size % 8) % 8;
    if padding > 0 {
        file.seek(SeekFrom::Current(padding as i64))?;
    }
    Ok(())
}

impl Header {
    pub(super) fn string(&self, tag: u32) -> Option<String> {
        let entry = self.entries.get(&tag)?;
        if entry.kind != 6 {
            return None;
        }
        let start = entry.offset as usize;
        let rest = self.data.get(start..)?;
        let end = rest.iter().position(|byte| *byte == 0)?;
        String::from_utf8(rest[..end].to_vec()).ok()
    }

    pub(super) fn string_array(&self, tag: u32) -> Option<Vec<String>> {
        let entry = self.entries.get(&tag)?;
        if entry.kind != 8 {
            return None;
        }
        let mut values = Vec::new();
        let mut offset = entry.offset as usize;
        if entry.count as usize > self.data.len().saturating_sub(offset) {
            return None;
        }
        for _ in 0..entry.count {
            let rest = self.data.get(offset..)?;
            let end = rest.iter().position(|byte| *byte == 0)?;
            values.push(String::from_utf8(rest[..end].to_vec()).ok()?);
            offset += end + 1;
        }
        Some(values)
    }

    /// Reads RPM file-capability metadata.
    pub(super) fn file_capabilities(
        &self,
        files: &[crate::archive::RpmPayloadFile],
    ) -> Result<std::collections::BTreeMap<String, Vec<u8>>> {
        let xattr_dict = if self.entries.contains_key(&TAG_XATTRSDICT) {
            self.string_array(TAG_XATTRSDICT).ok_or_else(|| {
                anyhow::anyhow!("RPM xattr dictionary metadata (tag {TAG_XATTRSDICT}) is malformed")
            })?
        } else {
            Vec::new()
        };
        let dict_declares_capability = xattr_dict
            .iter()
            .any(|name| name.trim() == "security.capability");
        if self.entries.contains_key(&TAG_FILEXATTRSX) {
            let entry = self.entries.get(&TAG_FILEXATTRSX).expect("checked tag");
            if entry.kind != 4 {
                bail!(
                    "RPM file xattr metadata has unexpected type {} (tag {TAG_FILEXATTRSX})",
                    entry.kind
                );
            }
            if entry.count > 0 {
                let start = entry.offset as usize;
                let bytes = (entry.count as usize)
                    .checked_mul(4)
                    .ok_or_else(|| anyhow::anyhow!("RPM file xattr metadata size overflows"))?;
                let end = start
                    .checked_add(bytes)
                    .ok_or_else(|| anyhow::anyhow!("RPM file xattr metadata offset overflows"))?;
                if self.data.get(start..end).is_none() {
                    bail!("RPM file xattr metadata is truncated or malformed");
                }
                if dict_declares_capability {
                    bail!("RPM package declares security.capability xattr metadata");
                }
                if xattr_dict.is_empty() {
                    bail!(
                        "RPM file xattr metadata is present without an xattr dictionary; cannot inspect it safely"
                    );
                }
                bail!(
                    "RPM file xattr metadata is present but its values cannot be safely interpreted; refusing"
                );
            }
        }
        if dict_declares_capability {
            bail!("RPM xattr dictionary declares security.capability; refusing");
        }
        let mut capabilities = std::collections::BTreeMap::new();
        let values = if self.entries.contains_key(&TAG_FILECAPS) {
            self.string_array(TAG_FILECAPS).ok_or_else(|| {
                anyhow::anyhow!("RPM package has malformed file capability metadata")
            })?
        } else {
            Vec::new()
        };
        if values.len() != files.len() {
            if values.iter().all(|value| value.trim().is_empty()) {
                return Ok(capabilities);
            }
            bail!("RPM file capability metadata does not match the file list");
        }
        for (file, value) in files.iter().zip(values.iter()) {
            let text = value.trim();
            if text.is_empty() {
                continue;
            }
            capabilities.insert(file.path.clone(), parse_capability_text(text)?);
        }
        Ok(capabilities)
    }

    pub(super) fn int16_array(&self, tag: u32) -> Option<Vec<u16>> {
        let entry = self.entries.get(&tag)?;
        if entry.kind != 3 {
            return None;
        }
        let start = entry.offset as usize;
        let end = start.checked_add(entry.count as usize * 2)?;
        let data = self.data.get(start..end)?;
        Some(
            data.as_chunks::<2>()
                .0
                .iter()
                .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]))
                .collect(),
        )
    }

    pub(super) fn int64_array(&self, tag: u32) -> Option<Vec<u64>> {
        let entry = self.entries.get(&tag)?;
        if entry.kind != 5 {
            return None;
        }
        let start = entry.offset as usize;
        let end = start.checked_add(entry.count as usize * 8)?;
        let data = self.data.get(start..end)?;
        Some(
            data.as_chunks::<8>()
                .0
                .iter()
                .map(|chunk| {
                    u64::from_be_bytes([
                        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                        chunk[7],
                    ])
                })
                .collect(),
        )
    }

    pub(super) fn int32_array(&self, tag: u32) -> Option<Vec<u32>> {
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

pub(super) fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}
