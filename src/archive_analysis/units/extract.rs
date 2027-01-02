//! Unit Exec path extraction.

use super::super::types::EXEC_KEYS;
use super::parse_exec_value;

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
        if !EXEC_KEYS.contains(&key.trim()) {
            continue;
        }
        let parsed = parse_exec_value(value);
        if !parsed.executable.is_empty() {
            paths.push(parsed.executable.to_string());
        }
    }
    paths
}

pub(crate) fn unit_path_hints(text: &str) -> (Vec<String>, Vec<String>) {
    let mut config = Vec::new();
    let mut data = Vec::new();
    for raw in text.lines() {
        let Some((key, value)) = raw.split_once('=') else {
            continue;
        };
        match key.trim() {
            "EnvironmentFile" => config.extend(
                value
                    .split_whitespace()
                    .map(|value| value.trim_start_matches('-'))
                    .filter(|path| path.starts_with('/'))
                    .map(str::to_string),
            ),
            "ConfigurationDirectory" => config.extend(directory_paths(value, "/etc/")),
            "StateDirectory" => data.extend(directory_paths(value, "/var/lib/")),
            "LogsDirectory" => data.extend(directory_paths(value, "/var/log/")),
            "CacheDirectory" => data.extend(directory_paths(value, "/var/cache/")),
            _ => {}
        }
    }
    (config, data)
}

fn directory_paths(values: &str, default_prefix: &str) -> Vec<String> {
    values
        .split_whitespace()
        .map(|value| {
            if value.starts_with('/') {
                value.to_string()
            } else {
                format!("{default_prefix}{value}")
            }
        })
        .collect()
}
