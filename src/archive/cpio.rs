//! Safe extraction of the `newc` cpio stream inside an RPM payload.
//!
//! Member paths and modes are untrusted. Extract below a private root without
//! following package-created symlinks.

use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

const HEADER: usize = 110;
const MAX_MEMBERS: usize = 1_000_000;

fn create_directory(path: &Path, mode: u32, directories: &mut Vec<(PathBuf, u32)>) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!(
                "cpio directory member is a symbolic link: {}",
                path.display()
            )
        }
        Ok(metadata) if !metadata.is_dir() => {
            bail!(
                "cpio directory member is not a directory: {}",
                path.display()
            )
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(path)
                .with_context(|| format!("creating directory {}", path.display()))?;
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", path.display()));
        }
    }
    // Keep the directory traversable until its members are in place. The
    // archive's mode is applied after extraction, with identity-changing bits
    // removed; a 0555 directory cannot receive its own contents.
    directories.push((path.to_path_buf(), mode & 0o1777));
    Ok(())
}

fn apply_directory_modes(directories: &mut [(PathBuf, u32)]) -> Result<()> {
    // Deepest directories first, matching the tar extractor.
    directories.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
    for (path, mode) in directories.iter() {
        let mode = if mode & 0o777 == 0 { 0o755 } else { *mode };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting permissions on {}", path.display()))?;
    }
    Ok(())
}

pub(crate) fn extract_cpio<R: Read>(reader: &mut R, root: &Path) -> Result<usize> {
    let mut members = 0usize;
    let mut unpacked: u64 = 0;
    let mut hardlinks: BTreeMap<(u32, u32, u32), PathBuf> = BTreeMap::new();
    let mut pending_hardlinks: BTreeMap<(u32, u32, u32), Vec<PathBuf>> = BTreeMap::new();
    let mut symlinks = BTreeSet::new();
    let mut directories: Vec<(PathBuf, u32)> = Vec::new();
    let mut first = true;
    loop {
        let mut header = [0u8; HEADER];
        match reader.read_exact(&mut header) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof && first => break,
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                bail!("cpio archive ends inside a header")
            }
            Err(error) => return Err(error.into()),
        }
        first = false;
        let magic = &header[..6];
        if magic != b"070701" && magic != b"070702" {
            bail!(
                "unsupported cpio magic: {:?}",
                String::from_utf8_lossy(magic)
            );
        }
        let inode = hex(&header[6..14])?;
        let mode = hex(&header[14..22])?;
        let nlink = hex(&header[38..46])?;
        let filesize = hex(&header[54..62])? as u64;
        let devmajor = hex(&header[62..70])?;
        let devminor = hex(&header[70..78])?;
        let namesize = hex(&header[94..102])? as usize;
        if namesize == 0 || namesize > 1 << 20 {
            bail!("cpio member has an invalid name length");
        }
        let mut name = vec![0u8; namesize];
        reader.read_exact(&mut name)?;
        let name = name
            .strip_suffix(&[0])
            .ok_or_else(|| anyhow::anyhow!("cpio member name is not NUL terminated"))?;
        let name = std::str::from_utf8(name)
            .map_err(|_| anyhow::anyhow!("cpio member name is not UTF-8"))?;
        skip_name_padding(reader, namesize)?;
        if name == "TRAILER!!!" {
            break;
        }
        unpacked = unpacked.saturating_add(filesize as u64);
        if unpacked > crate::tar::max_unpacked_bytes() {
            bail!(
                "cpio archive expands past {} bytes",
                crate::tar::max_unpacked_bytes()
            );
        }
        let parts = safe_parts(name)?;
        if parts.is_empty() {
            bail!("cpio member has no usable path: {name:?}");
        }
        if parts
            .iter()
            .take(parts.len() - 1)
            .scan(String::new(), |prefix, part| {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                Some(prefix.clone())
            })
            .any(|prefix| symlinks.contains(&prefix))
        {
            bail!("cpio member traverses a package-created symlink: {name:?}");
        }
        let relative = parts.join("/");
        let path = root.join(&relative);
        let kind = mode & 0o170000;
        match kind {
            0o040000 => {
                create_directory(&path, mode, &mut directories)?;
                if filesize > 0 {
                    copy_exact(reader, &mut std::io::sink(), filesize)?;
                    skip_padding(reader, filesize as usize)?;
                }
            }
            0o100000 => {
                let data_size = filesize;
                let is_hardlink = nlink > 1;
                let key = (devmajor, devminor, inode);
                if is_hardlink && data_size == 0 {
                    if let Some(target) = hardlinks.get(&key) {
                        if let Some(parent) = path.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        std::fs::hard_link(target, &path)
                            .with_context(|| format!("creating hardlink {}", path.display()))?;
                    } else {
                        // cpio may list the zero-data hardlink before the
                        // member that carries the content. Keep a placeholder
                        // and replace it when that member arrives.
                        if let Some(parent) = path.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        let file = std::fs::OpenOptions::new()
                            .create_new(true)
                            .write(true)
                            .open(&path)
                            .with_context(|| format!("creating {}", path.display()))?;
                        file.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))?;
                        pending_hardlinks.entry(key).or_default().push(path);
                    }
                } else {
                    if let Some(parent) = path.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let mut file = std::fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&path)
                        .with_context(|| format!("creating {}", path.display()))?;
                    copy_exact(reader, &mut file, data_size)?;
                    file.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))?;
                    if is_hardlink {
                        for pending in pending_hardlinks.remove(&key).unwrap_or_default() {
                            let _ = std::fs::remove_file(&pending);
                            std::fs::hard_link(&path, &pending).with_context(|| {
                                format!("linking pending hardlink {}", pending.display())
                            })?;
                        }
                        hardlinks.insert(key, path);
                    }
                }
                skip_padding(reader, filesize as usize)?;
            }
            0o120000 => {
                if filesize > 1 << 20 {
                    bail!("cpio symlink target is too large");
                }
                let mut target = vec![0u8; filesize as usize];
                reader.read_exact(&mut target)?;
                skip_padding(reader, filesize as usize)?;
                let target = std::str::from_utf8(&target)
                    .map_err(|_| anyhow::anyhow!("cpio symlink target is not UTF-8"))?;
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::os::unix::fs::symlink(target, &path)
                    .with_context(|| format!("creating symlink {}", path.display()))?;
                symlinks.insert(relative);
            }
            _ => bail!("cpio member {name:?} has an unsupported file type"),
        }
        members += 1;
        if members > MAX_MEMBERS {
            bail!("cpio archive holds more than {MAX_MEMBERS} members");
        }
    }
    if !pending_hardlinks.is_empty() {
        bail!("cpio archive has hardlinks without a data member");
    }
    apply_directory_modes(&mut directories)?;
    Ok(members)
}

fn hex(field: &[u8]) -> Result<u32> {
    let text = std::str::from_utf8(field)
        .map_err(|_| anyhow::anyhow!("cpio numeric field is not UTF-8"))?;
    u32::from_str_radix(text, 16).map_err(|_| anyhow::anyhow!("invalid cpio numeric field"))
}

fn safe_parts(name: &str) -> Result<Vec<String>> {
    if name.starts_with('/') || name.contains('\0') {
        bail!("cpio member has an absolute or NUL path: {name:?}");
    }
    let mut parts = Vec::new();
    for part in name.trim_start_matches("./").split('/') {
        match part {
            "" | "." => {}
            ".." => bail!("cpio member climbs out of the root: {name:?}"),
            part => parts.push(part.to_string()),
        }
    }
    Ok(parts)
}

fn skip_padding<R: Read>(reader: &mut R, size: usize) -> Result<()> {
    let padding = (4 - size % 4) % 4;
    let mut bytes = [0u8; 3];
    reader.read_exact(&mut bytes[..padding])?;
    Ok(())
}

fn skip_name_padding<R: Read>(reader: &mut R, namesize: usize) -> Result<()> {
    let padding = (4 - (HEADER + namesize) % 4) % 4;
    let mut bytes = [0u8; 3];
    reader.read_exact(&mut bytes[..padding])?;
    Ok(())
}

fn copy_exact<R: Read, W: Write>(reader: &mut R, writer: &mut W, size: u64) -> Result<()> {
    let mut remaining = size;
    let mut buffer = [0u8; 64 * 1024];
    while remaining > 0 {
        let wanted = remaining.min(buffer.len() as u64) as usize;
        reader.read_exact(&mut buffer[..wanted])?;
        writer.write_all(&buffer[..wanted])?;
        remaining -= wanted as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, mode: u32, size: u32, inode: u32, nlink: u32) -> Vec<u8> {
        let mut out = Vec::new();
        let fields = [
            inode,
            mode,
            0,
            0,
            nlink,
            0,
            size,
            0,
            0,
            0,
            0,
            (name.len() + 1) as u32,
            0,
        ];
        out.extend_from_slice(b"070701");
        for field in fields {
            out.extend_from_slice(format!("{field:08x}").as_bytes());
        }
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        while out.len() & 3 != 0 {
            out.push(0);
        }
        out
    }

    fn member(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
        let mut out = header(name, mode, data.len() as u32, 1, 1);
        out.extend_from_slice(data);
        while out.len() & 3 != 0 {
            out.push(0);
        }
        out
    }

    #[test]
    fn extracts_files_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let mut archive = Vec::new();
        archive.extend(member("pkg/hello", 0o100755, b"hello"));
        archive.extend(member("pkg/link", 0o120777, b"hello"));
        archive.extend(member("TRAILER!!!", 0, b""));
        let count = extract_cpio(&mut archive.as_slice(), dir.path()).unwrap();
        assert_eq!(count, 2);
        assert_eq!(
            std::fs::read(dir.path().join("pkg/hello")).unwrap(),
            b"hello"
        );
        assert_eq!(
            std::fs::read_link(dir.path().join("pkg/link")).unwrap(),
            Path::new("hello")
        );
    }

    #[test]
    fn directory_modes_are_applied_after_members_and_strip_identity_bits() {
        let dir = tempfile::tempdir().unwrap();
        let mut archive = header("pkg", 0o041777, 0, 1, 1);
        archive.extend(member("pkg/hello", 0o104755, b"hello"));
        archive.extend(member("TRAILER!!!", 0, b""));
        extract_cpio(&mut archive.as_slice(), dir.path()).unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("pkg/hello")).unwrap(),
            b"hello"
        );
        let directory_mode = std::fs::metadata(dir.path().join("pkg"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(directory_mode, 0o1777);
        let file_mode = std::fs::metadata(dir.path().join("pkg/hello"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(file_mode, 0o755);
    }

    #[test]
    fn refuses_path_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let mut archive = member("../outside", 0o100644, b"x");
        archive.extend(member("TRAILER!!!", 0, b""));
        assert!(extract_cpio(&mut archive.as_slice(), dir.path()).is_err());
    }

    #[test]
    fn refuses_a_directory_member_through_a_package_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).unwrap();
        let target = victim.to_str().unwrap();
        let mut archive = member("link", 0o120777, target.as_bytes());
        archive.extend(header("link", 0o040777, 0, 2, 1));
        archive.extend(member("TRAILER!!!", 0, b""));
        assert!(extract_cpio(&mut archive.as_slice(), dir.path()).is_err());
        let mode = std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "the symlink target was chmodded");
    }
}
