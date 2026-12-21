//! Reading the ar store and control archive of a Debian package.

use anyhow::{bail, Context, Result};
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Member names a `.deb` may carry its payload under.
pub(crate) const DATA_MEMBERS: [&str; 5] = [
    "data.tar",
    "data.tar.gz",
    "data.tar.xz",
    "data.tar.zst",
    "data.tar.bz2",
];

/// The same for the control archive.
pub(crate) const CONTROL_MEMBERS: [&str; 5] = [
    "control.tar",
    "control.tar.gz",
    "control.tar.xz",
    "control.tar.zst",
    "control.tar.bz2",
];

/// Maintainer scripts a Debian control archive may carry.
const MAINTAINER_SCRIPTS: [&str; 4] = ["preinst", "postinst", "prerm", "postrm"];

/// The control file and the maintainer scripts that ship beside it.
pub(crate) struct ControlInfo {
    pub(crate) text: String,
    pub(crate) maintainer_scripts: Vec<String>,
}

fn control_archive(archive: &Path, work: &Path) -> Result<Option<PathBuf>> {
    Ok(ar_member(archive, &CONTROL_MEMBERS, work)?.map(|(path, _)| path))
}

/// Reads one member from the control archive.
pub(crate) fn control_member(archive: &Path, name: &str) -> Result<Option<Vec<u8>>> {
    let work = tempfile::tempdir().context("creating a control archive directory")?;
    let Some(control_tar) = control_archive(archive, work.path())? else {
        return Ok(None);
    };
    read_member(&control_tar, name)
}

/// Reads the control file text without extracting the payload.
pub(crate) fn control_text(archive: &Path, work: &Path) -> Result<Option<String>> {
    let Some(control_tar) = control_archive(archive, work)? else {
        return Ok(None);
    };
    let Some(bytes) = read_member(&control_tar, "control")? else {
        return Ok(None);
    };
    Ok(Some(String::from_utf8_lossy(&bytes).to_string()))
}

/// Reads the control file and lists any Debian maintainer scripts.
pub(crate) fn control_info(archive: &Path, work: &Path) -> Result<Option<ControlInfo>> {
    let Some(control_tar) = control_archive(archive, work)? else {
        return Ok(None);
    };
    let Some(bytes) = read_member(&control_tar, "control")? else {
        return Ok(None);
    };
    let mut maintainer_scripts = Vec::new();
    for member in list_members(&control_tar)? {
        if member.kind != crate::tar::Kind::File {
            continue;
        }
        let name = member.path.trim_start_matches("./").trim_start_matches('/');
        if MAINTAINER_SCRIPTS.contains(&name) {
            maintainer_scripts.push(name.to_string());
        }
    }
    maintainer_scripts.sort();
    maintainer_scripts.dedup();
    Ok(Some(ControlInfo {
        text: String::from_utf8_lossy(&bytes).to_string(),
        maintainer_scripts,
    }))
}

/// Lifts the payload member (data.tar or a compressed data.tar) into `work`.
pub(crate) fn data_member(archive: &Path, work: &Path) -> Result<Option<PathBuf>> {
    let Some((payload, _)) = ar_member(archive, &DATA_MEMBERS, work)? else {
        return Ok(None);
    };
    Ok(Some(payload))
}

fn compression(path: &Path) -> Result<Option<&'static str>> {
    let mut file =
        std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut magic = [0u8; 6];
    let read = file.read(&mut magic)?;
    let magic = &magic[..read];
    if magic.starts_with(&[0x1f, 0x8b]) {
        return Ok(Some("gzip"));
    }
    if magic.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        return Ok(Some("xz"));
    }
    if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Ok(Some("zstd"));
    }
    if magic.starts_with(b"BZh")
        && magic
            .get(3)
            .is_some_and(|level| matches!(*level, b'1'..=b'9'))
    {
        return Ok(Some("bzip2"));
    }
    Ok(None)
}

fn decompressor(path: &Path) -> Result<Option<std::process::Child>> {
    let Some(program) = compression(path)? else {
        return Ok(None);
    };
    let Some(program) = crate::util::trusted_program(program) else {
        bail!("the decompressor {program} is not available in a system path");
    };
    let file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut command = Command::new(program);
    command
        .env_clear()
        .arg("-dc")
        .stdin(Stdio::from(file))
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // Safety: the closure only changes this child between fork and exec.
    unsafe {
        command.pre_exec(crate::util::apply_limits);
    }
    crate::util::require_single_threaded()?;
    let child = command
        .spawn()
        .with_context(|| format!("starting a decompressor for {}", path.display()))?;
    Ok(Some(child))
}

fn finish(mut child: std::process::Child, result: Result<()>) -> Result<()> {
    let status = child
        .wait()
        .with_context(|| "waiting for the decompressor")?;
    if !status.success() {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            if status.signal() == Some(libc::SIGPIPE) && result.is_ok() {
                return result;
            }
        }
        bail!("the decompressor stopped with {status}");
    }
    result
}

/// Reads one tar member from a possibly compressed tar file.
pub(crate) fn read_member(path: &Path, want: &str) -> Result<Option<Vec<u8>>> {
    let limit = crate::tar::max_unpacked_bytes();
    if let Some(mut child) = decompressor(path)? {
        let mut stream = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("the decompressor has no output to read"))?;
        let result = {
            let mut limited = (&mut stream).take(limit);
            crate::tar::read_member(&mut limited, want)
        };
        drop(stream);
        match result {
            Ok(bytes) => {
                finish(child, Ok(()))?;
                Ok(bytes)
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(error)
            }
        }
    } else {
        let file =
            std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let mut limited = file.take(limit);
        crate::tar::read_member(&mut limited, want)
    }
}

/// Extracts a possibly compressed tar file with the project's safe tar reader.
pub(crate) fn extract_member(path: &Path, destination: &Path) -> Result<()> {
    if let Some(mut child) = decompressor(path)? {
        let mut stream = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("the decompressor has no output to read"))?;
        let result = crate::tar::extract(&mut stream, destination).map(|_| ());
        drop(stream);
        finish(child, result)
    } else {
        let mut file =
            std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
        crate::tar::extract(&mut file, destination).map(|_| ())
    }
}

/// Lists tar members without extracting them.
pub(crate) fn list_members(path: &Path) -> Result<Vec<crate::tar::Member>> {
    let limit = crate::tar::max_unpacked_bytes();
    if let Some(mut child) = decompressor(path)? {
        let mut stream = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("the decompressor has no output to read"))?;
        let result = {
            let mut limited = (&mut stream).take(limit);
            crate::tar::members(&mut limited)
        };
        drop(stream);
        match result {
            Ok(members) => {
                finish(child, Ok(()))?;
                Ok(members)
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(error)
            }
        }
    } else {
        let file =
            std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let mut limited = file.take(limit);
        crate::tar::members(&mut limited)
    }
}

/// Reads an `ar` member name: spaces and one trailing slash come off. The
/// symbol table (`/`) and the long-name table (`//`) have no name of their own
/// and come back as `None`; anything else has to be a plain name.
pub(crate) fn member_name(raw: &[u8]) -> Result<Option<String>> {
    let trimmed = match raw.iter().position(|b| *b == b' ') {
        Some(end) => &raw[..end],
        None => raw,
    };
    if trimmed == b"/" || trimmed == b"//" {
        return Ok(None);
    }
    let trimmed = trimmed.strip_suffix(b"/").unwrap_or(trimmed);
    let name = std::str::from_utf8(trimmed)
        .map_err(|_| anyhow::anyhow!("a .deb member name is not valid UTF-8"))?;
    if name.is_empty()
        || name.contains('/')
        || name.contains("..")
        || name.chars().any(|c| !c.is_ascii_graphic())
    {
        bail!("a .deb member is named {name:?}, which is not a plain member name");
    }
    Ok(Some(name.to_string()))
}

/// Lifts one member out of a `.deb` (an `ar` archive) into a temporary file.
pub(crate) fn ar_member(
    archive: &Path,
    accepted: &[&str],
    work: &Path,
) -> Result<Option<(PathBuf, String)>> {
    let mut file =
        std::fs::File::open(archive).with_context(|| format!("opening {}", archive.display()))?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)
        .with_context(|| format!("reading {}", archive.display()))?;
    if &magic != b"!<arch>\n" {
        bail!(
            "{} is not a .deb archive (the ar header is missing)",
            archive.display()
        );
    }
    loop {
        let mut header = [0u8; 60];
        match file.read_exact(&mut header) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        // every member header ends with the ar terminator; a broken one means
        // the file is not the archive we think it is
        if &header[58..60] != b"`\n" {
            bail!(
                "{} has a damaged ar member header; it is not a usable .deb",
                archive.display()
            );
        }
        let Some(name) = member_name(&header[0..16])? else {
            let size = member_size(&header[48..58], archive, None)?;
            skip_member(&mut file, size, archive, None)?;
            continue;
        };
        let size = member_size(&header[48..58], archive, Some(&name))?;
        if accepted.contains(&name.as_str()) {
            if size > crate::tar::max_unpacked_bytes() {
                bail!(
                    "{} is larger than the unpack budget ({} bytes)",
                    name,
                    crate::tar::max_unpacked_bytes()
                );
            }
            crate::util::ensure_free_space(work)?;
            let temporary = work.join(format!("{name}.member"));
            let mut out = crate::archive::create_private(&temporary)?;
            let copied = std::io::copy(&mut (&mut file).take(size), &mut out)
                .with_context(|| format!("copying {name} out of {}", archive.display()))?;
            if copied != size {
                bail!("{} ended while extracting {name}", archive.display());
            }
            return Ok(Some((temporary, name)));
        }
        skip_member(&mut file, size, archive, Some(&name))?;
    }
}

/// Reads the decimal size field of an `ar` member header.
fn member_size(raw: &[u8], archive: &Path, member: Option<&str>) -> Result<u64> {
    let text = String::from_utf8_lossy(raw);
    text.trim().parse().with_context(|| {
        let what = match member {
            Some(name) => format!("the size of {name}"),
            None => "a member size".to_string(),
        };
        format!("reading {what} in {}", archive.display())
    })
}

/// Consumes one member's data, keeping the even-byte boundary the format uses.
fn skip_member(
    file: &mut std::fs::File,
    size: u64,
    archive: &Path,
    member: Option<&str>,
) -> Result<()> {
    let padded = size
        .checked_add(size % 2)
        .ok_or_else(|| anyhow::anyhow!("ar member size overflows: {size}"))?;
    let mut window = (&mut *file).take(padded);
    let what = match member {
        Some(name) => format!("skipping {name}"),
        None => "skipping a member without a name".to_string(),
    };
    let copied = std::io::copy(&mut window, &mut std::io::sink())
        .with_context(|| format!("{what} in {}", archive.display()))?;
    if copied != padded {
        bail!(
            "{} ended while {what} (expected {padded} bytes, got {copied})",
            archive.display()
        );
    }
    Ok(())
}
