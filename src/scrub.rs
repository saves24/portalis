//! Build path scrubbing: replaces builder paths in staged files and logs.

use crate::paths::Paths;
use crate::util::sandbox::BUILD_ROOT;
use anyhow::Result;
use std::fs;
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
        data = replace_bytes(&data, from.as_bytes(), to.as_bytes());
    }
    data
}

pub(crate) struct ScrubReport {
    pub leaked: usize,
    pub unreadable: usize,
}

pub(crate) fn check_leaks(report: &ScrubReport) -> Result<()> {
    if report.leaked > 0 {
        crate::util::warn(format_args!(
            "{} file(s) still carry a build path; continuing",
            report.leaked
        ));
    }
    if report.unreadable > 0 {
        crate::util::warn(format_args!(
            "{} path(s) could not be read while scrubbing build paths; continuing",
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
            let kind = match entry.file_type() {
                Ok(kind) => kind,
                Err(_) => {
                    report.unreadable += 1;
                    continue;
                }
            };
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() {
                stack.push(path);
                continue;
            }
            if !kind.is_file() || allowed.contains(&path) {
                continue;
            }
            let data = match fs::read(&path) {
                Ok(data) => data,
                Err(_) => {
                    report.unreadable += 1;
                    continue;
                }
            };
            if allowed
                .iter()
                .any(|allowed| contains_bytes(&data, allowed.to_string_lossy().as_bytes()))
            {
                continue;
            }
            let contains_builder = mappings
                .iter()
                .any(|(from, _)| !from.is_empty() && contains_bytes(&data, from.as_bytes()));
            if !contains_builder {
                continue;
            }
            if data.starts_with(b"\x7fELF") {
                report.leaked += 1;
                continue;
            }
            let scrubbed = apply_mappings(data.clone(), mappings);
            if scrubbed != data && fs::write(&path, scrubbed).is_err() {
                report.unreadable += 1;
            }
        }
    }
    Ok(report)
}

pub(crate) fn scrub_file(path: &Path, mappings: &[(String, String)]) -> std::io::Result<()> {
    let data = fs::read(path)?;
    let scrubbed = apply_mappings(data.clone(), mappings);
    if scrubbed != data {
        fs::write(path, scrubbed)?;
    }
    Ok(())
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn replace_bytes(haystack: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return haystack.to_vec();
    }
    let mut out = Vec::with_capacity(haystack.len());
    let mut index = 0;
    while index < haystack.len() {
        if haystack[index..].starts_with(needle) {
            out.extend_from_slice(with);
            index += needle.len();
        } else {
            out.push(haystack[index]);
            index += 1;
        }
    }
    out
}
