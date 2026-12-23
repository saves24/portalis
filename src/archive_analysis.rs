//! Static analysis of prebuilt archive layouts and command candidates.
//!
//! The analysis never executes archive content and only produces an in-memory
//! layout plan used by the normal install transaction.

use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use crate::store::command_paths::is_command_path;

const ROOTLESS_DIRS: [&str; 8] = [
    "bin", "sbin", "lib", "lib64", "lib32", "libexec", "share", "include",
];

const UNIT_SUFFIXES: [&str; 7] = [
    ".service",
    ".socket",
    ".timer",
    ".path",
    ".mount",
    ".automount",
    ".target",
];

const EXEC_KEYS: [&str; 7] = [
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

#[derive(Debug, Clone)]
pub(crate) struct PathMapping {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone)]
pub(crate) struct UnitCandidate {
    pub source: String,
    pub target: String,
}

#[derive(Debug, Clone)]
pub(crate) struct CommandCandidate {
    pub source: String,
    pub target: String,
    pub name: String,
    pub service: bool,
    pub script: bool,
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

struct EntryInfo {
    rel: String,
    path: PathBuf,
    is_dir: bool,
    is_symlink: bool,
    mode: u32,
}

impl EntryInfo {
    fn executable_file(&self) -> bool {
        !self.is_dir && !self.is_symlink && self.mode & 0o111 != 0
    }
}

fn logical(rel: &str) -> String {
    format!("/{}", rel.trim_start_matches('/'))
}

fn relative(logical: &str) -> &str {
    logical.trim_start_matches('/')
}

fn clean_target(value: &str) -> Result<String> {
    if !value.starts_with('/') {
        bail!("archive target path is not absolute: {value}");
    }
    let path = Path::new(value);
    let mut depth = 0usize;
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir | Component::Prefix(_) => {
                bail!("archive target path climbs or repeats its root: {value}");
            }
        }
    }
    if depth == 0 {
        bail!("archive target path has no filesystem entry: {value}");
    }
    Ok(value.to_string())
}

fn collect_entries(root: &Path) -> Result<Vec<EntryInfo>> {
    let mut entries = Vec::new();
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .follow_root_links(false)
    {
        let entry = entry.with_context(|| format!("walking {}", root.display()))?;
        if entry.path() == root {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(root)
            .context("taking a relative archive path")?
            .to_string_lossy()
            .replace('\\', "/");
        let metadata = fs::symlink_metadata(entry.path())
            .with_context(|| format!("reading {}", entry.path().display()))?;
        entries.push(EntryInfo {
            rel,
            path: entry.path().to_path_buf(),
            is_dir: entry.file_type().is_dir(),
            is_symlink: entry.file_type().is_symlink(),
            mode: metadata.permissions().mode() & 0o7777,
        });
    }
    entries.sort_by(|left, right| left.rel.cmp(&right.rel));
    Ok(entries)
}

fn top_level_dirs(entries: &[EntryInfo]) -> BTreeSet<String> {
    entries
        .iter()
        .filter(|entry| entry.is_dir && !entry.rel.contains('/'))
        .map(|entry| entry.rel.clone())
        .collect()
}

fn is_unit_suffix(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    UNIT_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix))
}

fn standard_unit_path(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.starts_with("usr/lib/systemd/system/")
        || lower.starts_with("lib/systemd/system/")
        || lower.starts_with("usr/local/lib/systemd/system/")
        || lower.starts_with("etc/systemd/system/")
}

fn read_prefix(path: &Path, limit: u64) -> Vec<u8> {
    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    let mut bytes = Vec::new();
    let _ = file.take(limit).read_to_end(&mut bytes);
    bytes
}

fn is_script(path: &Path) -> bool {
    let bytes = read_prefix(path, 512);
    let first = bytes.split(|byte| *byte == b'\n').next().unwrap_or(&[]);
    std::str::from_utf8(first)
        .ok()
        .map(str::trim)
        .is_some_and(|line| line.starts_with("#!"))
}

fn is_unit_file(entry: &EntryInfo) -> bool {
    if entry.is_dir || entry.is_symlink || !is_unit_suffix(&entry.rel) {
        return false;
    }
    let bytes = read_prefix(&entry.path, 256 * 1024);
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    text.lines().any(|line| {
        let line = line.trim();
        line == "[Unit]" || line == "[Service]" || line == "[Socket]" || line == "[Timer]"
    })
}

fn command_name_for(file_name: &str) -> String {
    crate::derive::raw_binary_identity(file_name)
        .map(|(name, _)| name)
        .unwrap_or_else(|| file_name.to_string())
}

fn is_installer_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "install.sh" | "install" | "setup.sh" | "uninstall.sh" | "update.sh"
    )
}

fn executable_path_kind(path: &Path) -> Result<Option<bool>> {
    if !crate::elf::is_elf(path) {
        return Ok(Some(is_script(path)).filter(|script| *script));
    }
    let Some(info) = crate::elf::elf_info(path) else {
        bail!("cannot read ELF header of {}", path.display());
    };
    if info.e_type == goblin::elf::header::ET_REL {
        bail!("{} is a relocatable ELF object", path.display());
    }
    if info.e_type == goblin::elf::header::ET_CORE {
        bail!("{} is an ELF core dump", path.display());
    }
    if info.e_type == goblin::elf::header::ET_DYN && info.entry == 0 && info.interpreter.is_none() {
        return Ok(None);
    }
    if info.bits != usize::BITS as u8 {
        bail!(
            "{} is a {}-bit ELF, but this host runs {}-bit programs",
            path.display(),
            info.bits,
            usize::BITS
        );
    }
    Ok(Some(false))
}

fn mapped_target(source: &str, mappings: &[PathMapping]) -> Option<String> {
    if let Some(mapping) = mappings.iter().find(|mapping| mapping.from == source) {
        return Some(mapping.to.clone());
    }
    mappings.iter().find_map(|mapping| {
        let prefix = format!("{}/", mapping.from);
        source
            .strip_prefix(&prefix)
            .map(|rest| format!("{}/{rest}", mapping.to))
    })
}

fn add_mapping(
    mappings: &mut Vec<PathMapping>,
    used_targets: &mut BTreeSet<String>,
    from: String,
    to: String,
) -> Result<()> {
    let to = clean_target(&to)?;
    if !used_targets.insert(to.clone()) {
        bail!("two archive paths map to the same target: {to}");
    }
    mappings.push(PathMapping { from, to });
    Ok(())
}

pub(crate) fn unit_exec_paths(text: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut in_service = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_service = line == "[Service]";
            continue;
        }
        if !in_service {
            continue;
        }
        let Some((key, value)) = raw.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if !EXEC_KEYS.contains(&key) {
            continue;
        }
        let value = value.trim();
        let value = value.trim_start_matches(&['-', '@', ':', '+', '!'][..]);
        let value = value.trim_start();
        let path = if let Some(quote) = value.chars().next().filter(|ch| *ch == '\'' || *ch == '"')
        {
            let rest = &value[quote.len_utf8()..];
            rest.split(quote).next().unwrap_or(rest)
        } else {
            value.split_whitespace().next().unwrap_or("")
        };
        if !path.is_empty() {
            paths.push(path.to_string());
        }
    }
    paths
}

fn unit_reference_paths(entries: &[EntryInfo], unit_files: &[UnitCandidate]) -> Vec<String> {
    let mut paths = Vec::new();
    for unit in unit_files {
        let rel = relative(&unit.source);
        if let Some(entry) = entries.iter().find(|entry| entry.rel.as_str() == rel) {
            if let Ok(text) = fs::read_to_string(&entry.path) {
                paths.extend(unit_exec_paths(&text));
            }
        }
    }
    paths
}

/// Analyzes a private extracted stage tree without changing it.
pub(crate) fn analyze_stage(root: &Path, package_name: &str) -> Result<ArchiveAnalysis> {
    if !root.is_dir() {
        bail!("archive stage is not a directory: {}", root.display());
    }
    let entries = collect_entries(root)?;
    let dirs = top_level_dirs(&entries);
    let has_usr = dirs.contains("usr");
    let has_rootless = ROOTLESS_DIRS.iter().any(|name| dirs.contains(*name));
    let flat_executables: Vec<&EntryInfo> = entries
        .iter()
        .filter(|entry| {
            entry.rel.split('/').count() == 1
                && entry.executable_file()
                && executable_path_kind(&entry.path).ok().flatten().is_some()
        })
        .collect();
    let layout = if has_usr {
        LayoutKind::Rooted
    } else if has_rootless {
        LayoutKind::Rootless
    } else if !flat_executables.is_empty() {
        LayoutKind::Flat
    } else if dirs.contains("opt") {
        LayoutKind::Opt
    } else {
        LayoutKind::Rooted
    };

    let mut mappings = Vec::new();
    let mut used_targets = BTreeSet::new();

    if layout == LayoutKind::Rootless {
        for name in ROOTLESS_DIRS {
            if dirs.contains(name) {
                add_mapping(
                    &mut mappings,
                    &mut used_targets,
                    logical(name),
                    format!("/usr/{name}"),
                )?;
            }
        }
    }

    let mut unit_files = Vec::new();
    for entry in &entries {
        if !is_unit_file(entry) {
            continue;
        }
        let source = logical(&entry.rel);
        let target = if standard_unit_path(&entry.rel) {
            source.clone()
        } else {
            let name = Path::new(&entry.rel)
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| anyhow::anyhow!("systemd unit has no file name: {}", entry.rel))?;
            format!("/usr/lib/systemd/system/{name}")
        };
        if target != source {
            add_mapping(
                &mut mappings,
                &mut used_targets,
                source.clone(),
                target.clone(),
            )?;
        }
        unit_files.push(UnitCandidate { source, target });
    }

    for entry in &flat_executables {
        let name = Path::new(&entry.rel)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&entry.rel);
        if is_installer_name(name) {
            continue;
        }
        let command = command_name_for(name);
        let target = format!("/usr/bin/{command}");
        add_mapping(
            &mut mappings,
            &mut used_targets,
            logical(&entry.rel),
            target,
        )?;
    }

    for entry in &entries {
        if entry.rel.split('/').count() != 1 || entry.is_dir || !entry.is_symlink {
            continue;
        }
        let Ok(link_target) = fs::read_link(&entry.path) else {
            continue;
        };
        if link_target.is_absolute() {
            continue;
        }
        let mut resolved = Vec::new();
        let mut valid = true;
        for component in link_target.components() {
            match component {
                Component::CurDir => {}
                Component::Normal(name) => resolved.push(name.to_string_lossy().to_string()),
                Component::ParentDir => {
                    if resolved.pop().is_none() {
                        valid = false;
                        break;
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    valid = false;
                    break;
                }
            }
        }
        if !valid || resolved.is_empty() {
            continue;
        }
        let source_target = format!("/{}", resolved.join("/"));
        let Some(mapped) = mapped_target(&source_target, &mappings) else {
            continue;
        };
        let prefix = if mapped.starts_with("/usr/lib/") {
            "/usr/lib"
        } else if mapped.starts_with("/usr/bin/") {
            "/usr/bin"
        } else {
            continue;
        };
        let name = Path::new(&entry.rel)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&entry.rel);
        if is_installer_name(name) {
            continue;
        }
        add_mapping(
            &mut mappings,
            &mut used_targets,
            logical(&entry.rel),
            format!("{prefix}/{name}"),
        )?;
    }

    for entry in &entries {
        if entry.rel.split('/').count() != 1 || entry.is_dir || entry.is_symlink {
            continue;
        }
        let Some(info) = crate::elf::elf_info(&entry.path) else {
            continue;
        };
        let library = info.soname.is_some()
            || (info.e_type == goblin::elf::header::ET_DYN
                && info.entry == 0
                && info.interpreter.is_none());
        if !library {
            continue;
        }
        let name = Path::new(&entry.rel)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(&entry.rel);
        let target = format!("/usr/lib/{name}");
        add_mapping(
            &mut mappings,
            &mut used_targets,
            logical(&entry.rel),
            target,
        )?;
    }

    let unit_refs = unit_reference_paths(&entries, &unit_files);

    let mut commands = Vec::new();
    for entry in &entries {
        if entry.is_dir || entry.is_symlink || !entry.executable_file() {
            continue;
        }
        let source = logical(&entry.rel);
        let mapped = mapped_target(&source, &mappings);
        let target = mapped.clone().unwrap_or_else(|| source.clone());
        if layout != LayoutKind::Flat && !is_command_path(&target) {
            continue;
        }
        if layout == LayoutKind::Flat && mapped.is_none() {
            continue;
        }
        let Some(_) = executable_path_kind(&entry.path)? else {
            continue;
        };
        let name = Path::new(&target)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        let script = is_script(&entry.path);
        let mut score = 0;
        let mut service = false;
        let ref_match = unit_refs.iter().any(|reference| {
            let reference = reference.trim();
            let reference_name = Path::new(reference)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or(reference);
            reference == source || reference == target || reference_name == name
        });
        if ref_match {
            service = true;
            score += 50;
        }
        if name == package_name {
            score += 30;
        }
        if target.starts_with("/usr/bin/") || target.starts_with("/usr/sbin/") {
            score += 10;
        }
        if target.contains("/libexec/") || target.starts_with("/opt/") {
            score -= 20;
        }
        commands.push(CommandCandidate {
            source,
            target,
            name,
            service,
            script,
            score,
        });
    }
    commands.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.target.cmp(&right.target))
    });

    let primary = {
        let mut best: Option<&CommandCandidate> = None;
        let mut tied = false;
        for command in &commands {
            match best {
                None => best = Some(command),
                Some(current) if command.score > current.score => {
                    best = Some(command);
                    tied = false;
                }
                Some(current) if command.score == current.score => tied = true,
                _ => {}
            }
        }
        best.filter(|command| !tied && command.score > 0)
            .map(|command| command.target.clone())
    };

    let mut warnings = Vec::new();
    if commands.len() > 1 && primary.is_none() {
        let names = commands
            .iter()
            .map(|command| command.name.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        warnings.push(format!(
            "multiple command candidates in a flat archive; no unique primary entry: {names}"
        ));
    }

    let mut config_paths = BTreeSet::new();
    let mut data_paths = BTreeSet::new();
    for entry in &entries {
        if entry.is_dir {
            continue;
        }
        let source = logical(&entry.rel);
        let target = mapped_target(&source, &mappings).unwrap_or_else(|| source.clone());
        if target.starts_with("/etc/") {
            config_paths.insert(target.clone());
        }
        if target.starts_with("/var/lib/")
            || target.starts_with("/var/log/")
            || target.starts_with("/var/cache/")
        {
            data_paths.insert(target);
        }
    }
    for unit in &unit_files {
        let path = root.join(relative(&unit.source));
        if let Ok(text) = fs::read_to_string(path) {
            let (unit_config, unit_data) = unit_path_hints(&text);
            config_paths.extend(unit_config);
            data_paths.extend(unit_data);
        }
    }

    Ok(ArchiveAnalysis {
        layout,
        mappings,
        commands,
        primary,
        units: unit_files,
        config_paths: config_paths.into_iter().collect(),
        data_paths: data_paths.into_iter().collect(),
        warnings,
    })
}

fn unit_path_hints(text: &str) -> (Vec<String>, Vec<String>) {
    let mut config = Vec::new();
    let mut data = Vec::new();
    for raw in text.lines() {
        let Some((key, value)) = raw.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let values = value.split_whitespace().collect::<Vec<_>>();
        match key {
            "EnvironmentFile" => {
                for value in values {
                    let path = value.trim_start_matches('-');
                    if path.starts_with('/') {
                        config.push(path.to_string());
                    }
                }
            }
            "ConfigurationDirectory" => {
                for value in values {
                    if value.starts_with('/') {
                        config.push(value.to_string());
                    } else {
                        config.push(format!("/etc/{value}"));
                    }
                }
            }
            "StateDirectory" => {
                for value in values {
                    if value.starts_with('/') {
                        data.push(value.to_string());
                    } else {
                        data.push(format!("/var/lib/{value}"));
                    }
                }
            }
            "LogsDirectory" => {
                for value in values {
                    if value.starts_with('/') {
                        data.push(value.to_string());
                    } else {
                        data.push(format!("/var/log/{value}"));
                    }
                }
            }
            "CacheDirectory" => {
                for value in values {
                    if value.starts_with('/') {
                        data.push(value.to_string());
                    } else {
                        data.push(format!("/var/cache/{value}"));
                    }
                }
            }
            _ => {}
        }
    }
    (config, data)
}

fn rewrite_exec_path(
    value: &str,
    paths: &BTreeMap<String, String>,
    commands: &BTreeMap<String, String>,
) -> String {
    let trimmed = value.trim_start();
    let prefix_len = trimmed
        .chars()
        .take_while(|ch| matches!(ch, '-' | '@' | ':' | '+' | '!'))
        .map(char::len_utf8)
        .sum::<usize>();
    let (prefix, rest) = trimmed.split_at(prefix_len);
    let rest = rest.trim_start();
    let (quote, started) = match rest.chars().next() {
        Some(quote @ ('\'' | '"')) => (Some(quote), &rest[quote.len_utf8()..]),
        _ => (None, rest),
    };
    let (executable, after) = match quote {
        Some(quote) => {
            let Some(end) = started.find(quote) else {
                return value.to_string();
            };
            (&started[..end], &started[end + quote.len_utf8()..])
        }
        None => match started.split_once(char::is_whitespace) {
            Some((executable, after)) => (executable, after),
            None => (started, ""),
        },
    };
    if executable.is_empty() || !executable.starts_with('/') {
        return value.to_string();
    }
    let replacement = paths.get(executable).cloned().or_else(|| {
        let base = Path::new(executable)
            .file_name()
            .and_then(|name| name.to_str())?;
        commands.get(base).cloned()
    });
    let Some(replacement) = replacement else {
        return value.to_string();
    };
    if replacement == executable {
        return value.to_string();
    }
    let quoted = match quote {
        Some(quote) => format!("{quote}{replacement}{quote}"),
        None => replacement,
    };
    let suffix = if after.is_empty() {
        String::new()
    } else {
        format!(" {after}")
    };
    format!("{prefix}{quoted}{suffix}")
}

fn rewrite_unit_text(
    text: &str,
    paths: &BTreeMap<String, String>,
    commands: &BTreeMap<String, String>,
) -> String {
    let trailing_newline = text.ends_with('\n');
    let mut lines = Vec::new();
    let mut section = String::new();
    for raw in text.lines() {
        let line = raw.trim_start();
        if line.starts_with('[') && line.ends_with(']') {
            section = line.to_string();
            lines.push(raw.to_string());
            continue;
        }
        if section == "[Service]" {
            if let Some((key, value)) = raw.split_once('=') {
                if EXEC_KEYS.contains(&key.trim()) {
                    let rewritten = rewrite_exec_path(value, paths, commands);
                    if rewritten != value {
                        lines.push(format!("{key}={rewritten}"));
                        continue;
                    }
                }
            }
        }
        lines.push(raw.to_string());
    }
    let mut output = lines.join("\n");
    if trailing_newline {
        output.push('\n');
    }
    output
}

fn move_tree(
    src_root: &Path,
    dst_root: &Path,
    rel: &str,
    mappings: &BTreeMap<String, String>,
) -> Result<()> {
    let src_dir = if rel.is_empty() {
        src_root.to_path_buf()
    } else {
        src_root.join(rel)
    };
    let dst_dir = if rel.is_empty() {
        dst_root.to_path_buf()
    } else {
        dst_root.join(rel)
    };
    if !dst_dir.exists() {
        fs::create_dir_all(&dst_dir)?;
        let mode = fs::symlink_metadata(&src_dir)?.permissions().mode() & 0o7777;
        fs::set_permissions(&dst_dir, fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting permissions on {}", dst_dir.display()))?;
    }
    let mut children: Vec<_> = fs::read_dir(&src_dir)
        .with_context(|| format!("reading {}", src_dir.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    children.sort_by_key(|child| child.file_name().to_string_lossy().into_owned());
    for child in children {
        let name = child.file_name().to_string_lossy().to_string();
        let child_rel = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let source = child.path();
        let kind = child.file_type()?;
        if let Some(target) = mappings.get(&logical(&child_rel)) {
            let target_rel = relative(target);
            let destination = dst_root.join(target_rel);
            if destination.exists() {
                bail!("layout mapping target already exists: {target}");
            }
            let parent = destination
                .parent()
                .ok_or_else(|| anyhow::anyhow!("layout target has no parent: {target}"))?;
            fs::create_dir_all(parent)?;
            fs::rename(&source, &destination).with_context(|| {
                format!("mapping {} to {}", source.display(), destination.display())
            })?;
        } else if kind.is_dir() {
            move_tree(src_root, dst_root, &child_rel, mappings)?;
        } else {
            let destination = dst_root.join(&child_rel);
            if destination.exists() {
                bail!("layout target already exists: {}", destination.display());
            }
            let parent = destination
                .parent()
                .ok_or_else(|| anyhow::anyhow!("layout target has no parent"))?;
            fs::create_dir_all(parent)?;
            fs::rename(&source, &destination).with_context(|| {
                format!("moving {} to {}", source.display(), destination.display())
            })?;
        }
    }
    fs::remove_dir(&src_dir).with_context(|| format!("removing {}", src_dir.display()))?;
    Ok(())
}

/// Rewrites unit ExecStart paths and applies the in-memory layout to the stage.
pub(crate) fn apply_layout(root: &Path, analysis: &ArchiveAnalysis) -> Result<()> {
    if analysis.mappings.is_empty() && analysis.units.is_empty() {
        return Ok(());
    }
    let path_map: BTreeMap<String, String> = analysis
        .mappings
        .iter()
        .map(|mapping| (mapping.from.clone(), mapping.to.clone()))
        .collect();
    let mut command_map = BTreeMap::new();
    let mut duplicate_names = BTreeSet::new();
    for command in &analysis.commands {
        if command_map
            .insert(command.name.clone(), command.target.clone())
            .is_some()
        {
            duplicate_names.insert(command.name.clone());
        }
    }
    for duplicate in duplicate_names {
        command_map.remove(&duplicate);
    }

    for unit in &analysis.units {
        let source = root.join(relative(&unit.source));
        let Ok(text) = fs::read_to_string(&source) else {
            continue;
        };
        let rewritten = rewrite_unit_text(&text, &path_map, &command_map);
        if rewritten != text {
            let mode = fs::symlink_metadata(&source)?.permissions().mode() & 0o7777;
            fs::write(&source, rewritten)
                .with_context(|| format!("rewriting unit {}", source.display()))?;
            fs::set_permissions(&source, fs::Permissions::from_mode(mode))?;
        }
    }

    if analysis.mappings.is_empty() {
        return Ok(());
    }

    let parent = root
        .parent()
        .ok_or_else(|| anyhow::anyhow!("archive stage has no parent: {}", root.display()))?;
    let root_mode = fs::symlink_metadata(root)?.permissions().mode() & 0o7777;
    let mut sequence = 0u32;
    let mapped = loop {
        let candidate = parent.join(format!(
            ".portalis-layout-{}-{}",
            std::process::id(),
            sequence
        ));
        sequence += 1;
        match fs::create_dir(&candidate) {
            Ok(()) => break candidate,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("creating {}", candidate.display()))
            }
        }
    };
    let mappings = path_map;
    if let Err(error) = move_tree(root, &mapped, "", &mappings) {
        let _ = fs::remove_dir_all(&mapped);
        return Err(error);
    }
    fs::rename(&mapped, root).with_context(|| format!("replacing {}", root.display()))?;
    fs::set_permissions(root, fs::Permissions::from_mode(root_mode))?;
    Ok(())
}

#[cfg(test)]
mod tests;
