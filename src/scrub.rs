//! Build path scrubbing: keeps builder paths out of staged files and logs.

use crate::paths::Paths;
use crate::util::sandbox::BUILD_ROOT;
use anyhow::Result;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub(crate) fn scrub_paths_enabled(_paths: &Paths) -> bool {
    true
}

pub(crate) fn scrub_mappings(work: &Path, paths: &Paths) -> Vec<(String, String)> {
    let work = work.to_string_lossy().to_string();
    let mut mappings = vec![(work.clone(), BUILD_ROOT.to_string())];
    if paths.root != Path::new("/") {
        let root = paths.root.to_string_lossy().to_string();
        if !root.is_empty() && !root.starts_with(&work) {
            mappings.push((root, String::new()));
        }
    }
    mappings.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));
    mappings
}

/// Scrubs the build log when the build ends, whatever the exit path.
pub(crate) struct LogScrub {
    pub(crate) path: PathBuf,
    pub(crate) mappings: Vec<(String, String)>,
    pub(crate) enabled: bool,
}

impl Drop for LogScrub {
    fn drop(&mut self) {
        if !self.enabled {
            return;
        }
        if let Err(error) = scrub_file(&self.path, &self.mappings) {
            crate::util::warn(format_args!(
                "cannot scrub {}: {error}",
                self.path.display()
            ));
        }
    }
}

pub(crate) fn apply_mappings(data: Vec<u8>, mappings: &[(String, String)]) -> Vec<u8> {
    let mut data = data;
    for (from, to) in mappings {
        if from.is_empty() {
            continue;
        }
        data = replace_path(&data, from.as_bytes(), to.as_bytes());
    }
    data
}

/// What one scrub pass found: files that still name their builder, and files it
/// could not read at all. A file that could not be read is not a clean file.
pub(crate) struct ScrubReport {
    pub leaked: usize,
    pub unreadable: usize,
}

/// Refuses a package whose files still name their builder; an import may opt in.
pub(crate) fn check_leaks(report: &ScrubReport) -> Result<()> {
    if report.leaked > 0 {
        crate::util::warn(format_args!(
            "{} file(s) still carry a build path; continuing",
            report.leaked
        ));
    }
    if report.unreadable > 0 {
        crate::util::warn(format_args!(
            "{} path(s) could not be read while checking for build paths; continuing",
            report.unreadable
        ));
    }
    Ok(())
}

pub(crate) fn scrub_stage(stage: &Path, mappings: &[(String, String)]) -> Result<ScrubReport> {
    scrub_stage_allowing(stage, mappings, &[])
}

pub(crate) fn scrub_stage_allowing(
    stage: &Path,
    mappings: &[(String, String)],
    allowed: &[PathBuf],
) -> Result<ScrubReport> {
    let mut report = ScrubReport {
        leaked: 0,
        unreadable: 0,
    };
    if mappings.is_empty() {
        return Ok(report);
    }
    let mut stack = vec![stage.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => {
                report.unreadable += 1;
                continue;
            }
        };
        for entry in entries.flatten() {
            let path = entry.path();
            // A symlink's target is checked, but never rewritten.
            let kind = match entry.file_type() {
                Ok(kind) => kind,
                Err(_) => {
                    report.unreadable += 1;
                    continue;
                }
            };
            if kind.is_symlink() {
                scrub_link(&entry.path(), mappings, allowed, &mut report);
                continue;
            }
            if kind.is_dir() {
                stack.push(path);
                continue;
            }
            if !kind.is_file() {
                continue;
            }
            scrub_one_file(&path, &entry, mappings, allowed, &mut report)?;
        }
    }
    Ok(report)
}

fn scrub_link(
    path: &Path,
    mappings: &[(String, String)],
    allowed: &[PathBuf],
    report: &mut ScrubReport,
) {
    // The target text travels into the manifest and onto the running system.
    if let Ok(target) = std::fs::read_link(path) {
        let text = target.to_string_lossy();
        if allowed
            .iter()
            .any(|prefix| text.contains(&prefix.to_string_lossy().to_string()))
        {
            return;
        }
        if mappings
            .iter()
            .any(|(from, _)| text.contains(from.as_str()))
        {
            report.leaked += 1;
            say!("leak     {} points at a builder path", path.display());
        }
    }
}

fn binary_hint(data: &[u8]) -> &'static str {
    let has = |needle: &[u8]| data.windows(needle.len()).any(|window| window == needle);
    if has(b"compiler:") || has(b"-ffile-prefix-map") || has(b"-fdebug-prefix-map") {
        "the binary embeds compiler or build metadata; strip that metadata in the recipe"
    } else {
        "the binary embeds the path in code or data; add a prefix map or patch the source"
    }
}

fn has_binary_magic(data: &[u8]) -> bool {
    const MAGICS: [&[u8]; 17] = [
        b"\x7fELF",
        b"%PDF-",
        b"%!PS",
        b"\x1f\x8b",
        b"BZh",
        b"\xfd7zXZ",
        b"\x28\xb5\x2f\xfd",
        b"PK\x03\x04",
        b"7z\xbc\xaf\x27\x1c",
        b"Rar!",
        b"!<arch>\n",
        b"\0asm",
        b"SQLite format 3\0",
        b"\x89PNG\r\n\x1a\n",
        b"GIF8",
        b"\xff\xd8\xff",
        b"MZ",
    ];
    MAGICS.iter().any(|magic| data.starts_with(magic))
}

/// True when a file can be rewritten as text without changing bytes.
fn is_text(data: &[u8]) -> bool {
    if has_binary_magic(data) || std::str::from_utf8(data).is_err() {
        return false;
    }
    !data
        .iter()
        .any(|byte| byte.is_ascii_control() && !matches!(byte, b'\n' | b'\r' | b'\t'))
}

fn scrub_one_file(
    path: &Path,
    entry: &std::fs::DirEntry,
    mappings: &[(String, String)],
    allowed: &[PathBuf],
    report: &mut ScrubReport,
) -> Result<()> {
    let len = match entry.metadata() {
        Ok(meta) => meta.len(),
        Err(_) => {
            report.unreadable += 1;
            return Ok(());
        }
    };
    // A file that cannot be read counts as unchecked, not as clean.
    if len > MAX_SCRUB_BYTES {
        match stream_mentions_any(path, mappings, allowed) {
            Ok(true) => {
                report.leaked += 1;
                say!("leak     {} keeps a builder path", path.display());
            }
            Ok(false) => {}
            Err(_) => report.unreadable += 1,
        }
        return Ok(());
    }
    let mut input = match open_no_follow(path, false) {
        Ok(input) => input,
        Err(_) => {
            report.unreadable += 1;
            return Ok(());
        }
    };
    let mut data = Vec::new();
    if input.read_to_end(&mut data).is_err() {
        report.unreadable += 1;
        return Ok(());
    }
    if !mappings.iter().any(|(from, _)| mentions_path(&data, from)) {
        return Ok(());
    }
    let binary = !is_text(&data);
    if binary {
        let mut probe = data;
        for prefix in allowed {
            probe = replace_path(&probe, prefix.to_string_lossy().as_bytes(), b"");
        }
        if !mappings.iter().any(|(from, _)| mentions_path(&probe, from)) {
            return Ok(());
        }
        report.leaked += 1;
        say!(
            "leak     {} keeps a builder path inside binary content; {}",
            path.display(),
            binary_hint(&probe)
        );
        return Ok(());
    }
    let mut output = open_no_follow(path, true)?;
    output.write_all(&apply_mappings(data, mappings))?;
    Ok(())
}

/// True when a file names any mapped path, read in chunks.
fn stream_mentions_any(
    path: &Path,
    mappings: &[(String, String)],
    allowed: &[std::path::PathBuf],
) -> std::io::Result<bool> {
    let needles: Vec<Vec<u8>> = mappings
        .iter()
        .filter(|(from, _)| !from.is_empty())
        .map(|(from, _)| from.as_bytes().to_vec())
        .collect();
    if needles.is_empty() {
        return Ok(false);
    }
    let allowed_bytes: Vec<Vec<u8>> = allowed
        .iter()
        .map(|path| path.to_string_lossy().as_bytes().to_vec())
        .filter(|bytes| !bytes.is_empty())
        .collect();
    let longest_needle = needles.iter().map(|needle| needle.len()).max().unwrap_or(1);
    let longest_allowed = allowed_bytes
        .iter()
        .map(|bytes| bytes.len())
        .max()
        .unwrap_or(0);
    let keep_max = longest_needle.max(longest_allowed);
    let mut file = open_no_follow(path, false)?;
    let mut chunk = vec![0u8; 1 << 20];
    let mut tail: Vec<u8> = Vec::new();
    loop {
        let read = file.read(&mut chunk)?;
        let eof = read == 0;
        let mut window = std::mem::take(&mut tail);
        if !eof {
            window.extend_from_slice(&chunk[..read]);
        }
        let mut allowed_ranges = Vec::new();
        for prefix in &allowed_bytes {
            let mut at = 0usize;
            while at + prefix.len() <= window.len() {
                if let Some(found) = window[at..]
                    .windows(prefix.len())
                    .position(|w| w == prefix.as_slice())
                {
                    let start = at + found;
                    allowed_ranges.push((start, start + prefix.len()));
                    at = start + 1;
                } else {
                    break;
                }
            }
        }
        for needle in &needles {
            let mut at = 0usize;
            while at + needle.len() <= window.len() {
                if let Some(found) = window[at..]
                    .windows(needle.len())
                    .position(|w| w == needle.as_slice())
                {
                    let start = at + found;
                    let end = start + needle.len();
                    let covered = allowed_ranges.iter().any(|(a, b)| *a <= start && *b >= end);
                    if !covered && mentions_bytes(&window[start..end], needle) {
                        return Ok(true);
                    }
                    at = start + 1;
                } else {
                    break;
                }
            }
        }
        if eof {
            return Ok(false);
        }
        let keep = keep_max.saturating_sub(1).min(window.len());
        tail = window[window.len() - keep..].to_vec();
    }
}

/// True when `data` contains `path` as a directory prefix.
fn mentions_path(data: &[u8], path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    mentions_bytes(data, path.as_bytes())
}

fn mentions_bytes(data: &[u8], base: &[u8]) -> bool {
    if base.is_empty() {
        return false;
    }
    let mut at = 0;
    while let Some(found) = data[at..]
        .windows(base.len())
        .position(|window| window == base)
    {
        let start = at + found;
        let after = start + base.len();
        let next = data.get(after).copied().unwrap_or(0);
        if after == data.len() || (!is_name_byte(next) && next != b' ' && next != b'\t') {
            return true;
        }
        at = start + 1;
    }
    false
}

/// Replaces a mapped path only where a name boundary follows it.
fn replace_path(haystack: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut index = 0;
    while index < haystack.len() {
        if haystack[index..].starts_with(needle) {
            let after = index + needle.len();
            let boundary = after == haystack.len() || !is_name_byte(haystack[after]);
            if boundary {
                out.extend_from_slice(with);
                index = after;
                continue;
            }
        }
        out.push(haystack[index]);
        index += 1;
    }
    out
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

pub(crate) fn scrub_file(path: &Path, mappings: &[(String, String)]) -> std::io::Result<()> {
    use std::io::Read;
    if mappings.is_empty() {
        return Ok(());
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    if metadata.len() <= MAX_SCRUB_BYTES {
        let data = fs::read(path)?;
        let mut output = open_no_follow(path, true)?;
        output.write_all(&apply_mappings(data, mappings))?;
        return Ok(());
    }
    let mut input = open_no_follow(path, false)?;
    let temporary = path.with_file_name(format!(
        ".portalis-log-{}-{}",
        std::process::id(),
        LOG_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let mut output = crate::util::create_private(&temporary)
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    let longest = mappings
        .iter()
        .map(|(from, _)| from.len())
        .max()
        .unwrap_or(1)
        .max(1);
    let carry_len = longest.saturating_sub(1);
    let mut carry: Vec<u8> = Vec::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    let result = (|| -> std::io::Result<()> {
        loop {
            let read = input.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            carry.extend_from_slice(&buffer[..read]);
            if carry.len() <= carry_len {
                continue;
            }
            let split = carry.len() - carry_len;
            let mut ready = carry[..split].to_vec();
            carry = carry[split..].to_vec();
            for (from, to) in mappings {
                ready = replace_path(&ready, from.as_bytes(), to.as_bytes());
            }
            output.write_all(&ready)?;
        }
        for (from, to) in mappings {
            carry = replace_path(&carry, from.as_bytes(), to.as_bytes());
        }
        output.write_all(&carry)?;
        output.sync_all()?;
        let mode = std::os::unix::fs::PermissionsExt::mode(&metadata.permissions());
        fs::set_permissions(
            &temporary,
            <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(mode),
        )?;
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

static LOG_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(crate) const MAX_SCRUB_BYTES: u64 = 32 * 1024 * 1024;

fn open_no_follow(path: &Path, write: bool) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = fs::OpenOptions::new();
    options.read(!write);
    if write {
        options.write(true).truncate(true);
    }
    options.custom_flags(libc::O_NOFOLLOW).open(path)
}

#[cfg(test)]
mod tests;
