//! Systemd unit path rewriting.

use std::collections::BTreeMap;
use std::path::Path;

use super::super::types::EXEC_KEYS;
use super::parse_exec_value;

pub(crate) fn rewrite_exec_path(
    value: &str,
    paths: &BTreeMap<String, String>,
    commands: &BTreeMap<String, String>,
) -> String {
    let parsed = parse_exec_value(value);
    let Some(after) = parsed.after else {
        return value.to_string();
    };
    if parsed.executable.is_empty() || !parsed.executable.starts_with('/') {
        return value.to_string();
    }
    let replacement = paths.get(parsed.executable).cloned().or_else(|| {
        let base = Path::new(parsed.executable)
            .file_name()
            .and_then(|name| name.to_str())?;
        commands.get(base).cloned()
    });
    let Some(replacement) = replacement else {
        return value.to_string();
    };
    if replacement == parsed.executable {
        return value.to_string();
    }
    let quoted = match parsed.quote {
        Some(quote) => format!("{quote}{replacement}{quote}"),
        None => replacement,
    };
    let suffix = if after.is_empty() {
        String::new()
    } else {
        format!(" {after}")
    };
    format!("{}{quoted}{suffix}", parsed.prefix)
}

pub(crate) fn rewrite_unit_text(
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
