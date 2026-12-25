//! Systemd unit path extraction and rewriting.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::entries::*;
use super::types::*;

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

pub(super) fn unit_reference_paths(
    entries: &[EntryInfo],
    unit_files: &[UnitCandidate],
) -> Vec<String> {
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

pub(super) fn unit_path_hints(text: &str) -> (Vec<String>, Vec<String>) {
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

pub(super) fn rewrite_exec_path(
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

pub(super) fn rewrite_unit_text(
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
