//! Archive analysis data types and constants.

use std::path::PathBuf;

pub(super) const ROOTLESS_DIRS: [&str; 8] = [
    "bin", "sbin", "lib", "lib64", "lib32", "libexec", "share", "include",
];

pub(super) const UNIT_SUFFIXES: [&str; 7] = [
    ".service",
    ".socket",
    ".timer",
    ".path",
    ".mount",
    ".automount",
    ".target",
];

pub(super) const EXEC_KEYS: [&str; 7] = [
    "ExecStart",
    "ExecStartPre",
    "ExecStartPost",
    "ExecReload",
    "ExecStop",
    "ExecStopPost",
    "ExecCondition",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum LayoutKind {
    #[default]
    Rooted,
    Rootless,
    Flat,
    Opt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MappingKind {
    Move,
    Link,
}

#[derive(Debug, Clone)]
pub(crate) struct PathMapping {
    pub from: String,
    pub to: String,
    pub kind: MappingKind,
}

#[derive(Debug, Clone)]
pub(crate) struct UnitCandidate {
    pub source: String,
}

#[derive(Debug, Clone)]
pub(crate) struct CommandCandidate {
    pub target: String,
    pub name: String,
    pub score: i32,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ArchiveAnalysis {
    pub layout: LayoutKind,
    pub mappings: Vec<PathMapping>,
    pub commands: Vec<CommandCandidate>,
    pub primary: Option<String>,
    pub units: Vec<UnitCandidate>,
    pub config_paths: Vec<String>,
    pub data_paths: Vec<String>,
    pub warnings: Vec<String>,
}

pub(super) struct EntryInfo {
    pub(super) rel: String,
    pub(super) path: PathBuf,
    pub(super) is_dir: bool,
    pub(super) is_symlink: bool,
    pub(super) mode: u32,
}

impl EntryInfo {
    pub(super) fn executable_file(&self) -> bool {
        !self.is_dir && !self.is_symlink && self.mode & 0o111 != 0
    }
}
