use std::path::{Component, Path};

use anyhow::{bail, Result};

pub(crate) fn tmpfiles_config_dir_rules(text: &str) -> Result<Vec<String>> {
    let mut dirs = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains('\\') || line.contains('\'') || line.contains('"') {
            bail!("line {} uses escapes or quoting", index + 1);
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if !(5..=7).contains(&fields.len()) {
            bail!(
                "line {} has {} fields, expected 5..=7",
                index + 1,
                fields.len()
            );
        }
        let rule = fields[0];
        if rule != "d" && rule != "d-" {
            bail!(
                "line {} uses rule type {rule}; only d or d- are allowed",
                index + 1
            );
        }
        let path = fields[1];
        dirs.push(path.to_string());
        if !path.starts_with("/var/") || path == "/var" {
            bail!("line {} has path {path}; it must be under /var/", index + 1);
        }
        if path.contains(['*', '?', '[', ']', '{', '}', '%']) {
            bail!(
                "line {} has path {path} with glob or specifier characters",
                index + 1
            );
        }
        if path.chars().any(char::is_control) {
            bail!("line {} has path {path} with control characters", index + 1);
        }
        let mut path_components = Path::new(path).components();
        if !matches!(path_components.next(), Some(Component::RootDir))
            || path_components.any(|component| !matches!(component, Component::Normal(_)))
        {
            bail!(
                "line {} has path {path} with relative or empty components",
                index + 1
            );
        }
        let mode = fields[2];
        if mode.len() < 3
            || mode.len() > 4
            || !mode.bytes().all(|byte| (b'0'..=b'7').contains(&byte))
        {
            bail!(
                "line {} has mode {mode}; expected 3..=4 octal digits",
                index + 1
            );
        }
        for (position, field) in [(3, fields[3]), (4, fields[4])] {
            if field.is_empty() || field == "-" || field.contains('/') {
                bail!(
                    "line {} has invalid user/group field {field} in position {}",
                    index + 1,
                    position
                );
            }
        }
        if let Some(age) = fields.get(5) {
            if *age != "-" {
                bail!("line {} has age {age}; only - is allowed", index + 1);
            }
        }
        if let Some(arg) = fields.get(6) {
            if *arg != "-" {
                bail!("line {} has argument {arg}; only - is allowed", index + 1);
            }
        }
    }
    Ok(dirs)
}

fn sysusers_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_uppercase() || first == '_') {
        return false;
    }
    name.len() <= 31
        && chars.all(|c| {
            c.is_ascii_lowercase()
                || c.is_ascii_uppercase()
                || c.is_ascii_digit()
                || c == '_'
                || c == '-'
        })
}

fn sysusers_abs_path_ok(path: &str) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    let mut components = Path::new(path).components();
    matches!(components.next(), Some(Component::RootDir))
        && components.all(|component| matches!(component, Component::Normal(_)))
}

fn sysusers_id_ok(id: &str) -> bool {
    let numeric = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if id == "-" || numeric(id) || sysusers_abs_path_ok(id) {
        return true;
    }
    if let Some((head, tail)) = id.split_once(':') {
        let head_ok = head == "-" || numeric(head) || sysusers_abs_path_ok(head);
        let tail_ok = tail == "-" || numeric(tail) || sysusers_name_ok(tail);
        return head_ok && tail_ok;
    }
    false
}

const PRIVILEGED_GROUPS: &[&str] = &[
    "root", "wheel", "sudo", "adm", "disk", "shadow", "kmem", "docker", "lxd",
];

fn is_privileged_group(name: &str) -> bool {
    PRIVILEGED_GROUPS.contains(&name)
}

struct SysusersToken<'a> {
    value: &'a str,
    quoted: bool,
}

fn sysusers_tokenize(line: &str) -> Result<Vec<SysusersToken<'_>>> {
    let mut tokens = Vec::new();
    let mut rest = line;
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        if rest.starts_with('"') {
            let inner = &rest[1..];
            let Some(close) = inner.find('"') else {
                bail!("field has an unbalanced double quote");
            };
            let value = &inner[..close];
            rest = &inner[close + 1..];
            let mut chars = rest.chars();
            match chars.next() {
                None => {}
                Some(c) if c.is_whitespace() => {
                    rest = chars.as_str();
                }
                Some(c) => bail!(
                    "double quote closes mid-field before {c:?}; the quote must end the field"
                ),
            }
            tokens.push(SysusersToken {
                value,
                quoted: true,
            });
        } else {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            let value = &rest[..end];
            rest = &rest[end..];
            if value.contains('"') {
                bail!("double quote appears inside field {value:?}");
            }
            tokens.push(SysusersToken {
                value,
                quoted: false,
            });
        }
    }
    Ok(tokens)
}

pub(crate) fn sysusers_config_rules(text: &str) -> Result<()> {
    struct SysusersLine<'a> {
        number: usize,
        tokens: Vec<SysusersToken<'a>>,
    }
    let mut lines: Vec<SysusersLine> = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let number = index + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains(['\'', '\\', '*', '?', '[', ']', '{', '}', '%']) {
            bail!(
                "line {} uses single quotes, escapes, or glob/specifier characters",
                number
            );
        }
        if line.chars().any(char::is_control) {
            bail!("line {} contains control characters", number);
        }
        let tokens = sysusers_tokenize(line)?;
        lines.push(SysusersLine { number, tokens });
    }

    for line in &lines {
        let number = line.number;
        let fields: Vec<&str> = line.tokens.iter().map(|token| token.value).collect();
        match fields[0] {
            "u" | "u!" => {
                if !(3..=6).contains(&fields.len()) {
                    bail!(
                        "line {} is a {} rule with {} fields; expected 3..=6",
                        number,
                        fields[0],
                        fields.len()
                    );
                }
                for (position, token) in line.tokens.iter().enumerate() {
                    if token.quoted && (fields[0] != "u" || position != 3) {
                        bail!(
                            "line {} has a quoted field at position {}; only the description field of a u rule may be quoted",
                            number,
                            position
                        );
                    }
                }
                match fields[1].split_once(':') {
                    Some((name, group)) => {
                        if !sysusers_name_ok(name) {
                            bail!(
                                "line {} has user name {name}; expected [a-zA-Z_][a-zA-Z0-9_-]{{0,30}}",
                                number
                            );
                        }
                        if !sysusers_name_ok(group) {
                            bail!(
                                "line {} has group name {group}; expected [a-zA-Z_][a-zA-Z0-9_-]{{0,30}}",
                                number
                            );
                        }
                        if is_privileged_group(group) {
                            bail!("line {} references privileged group {group}", number);
                        }
                    }
                    None => {
                        if !sysusers_name_ok(fields[1]) {
                            bail!(
                                "line {} has user name {}; expected [a-zA-Z_][a-zA-Z0-9_-]{{0,30}}",
                                number,
                                fields[1]
                            );
                        }
                    }
                }
                if !sysusers_id_ok(fields[2]) {
                    bail!(
                        "line {} has ID field {}; expected -, a numeric ID, an absolute path, or uid:gid/uid:group",
                        number,
                        fields[2]
                    );
                }
                if let Some((_, group)) = fields[2].split_once(':') {
                    if group != "-"
                        && !group.chars().all(|c| c.is_ascii_digit())
                        && is_privileged_group(group)
                    {
                        bail!(
                            "line {} has ID field {} referencing privileged group {group}",
                            number,
                            fields[2]
                        );
                    }
                }
                if let Some(home) = fields.get(4) {
                    if *home != "-" && !sysusers_abs_path_ok(home) {
                        bail!(
                            "line {} has home {home}; it must be - or an absolute path",
                            number
                        );
                    }
                }
                if let Some(shell) = fields.get(5) {
                    if *shell != "-" && !sysusers_abs_path_ok(shell) {
                        bail!(
                            "line {} has shell {shell}; it must be - or an absolute path",
                            number
                        );
                    }
                }
            }
            "g" | "g!" => {
                if !(2..=3).contains(&fields.len()) {
                    bail!(
                        "line {} is a {} rule with {} fields; expected 2..=3",
                        number,
                        fields[0],
                        fields.len()
                    );
                }
                for (position, token) in line.tokens.iter().enumerate() {
                    if token.quoted {
                        bail!(
                            "line {} has a quoted field at position {}; only the description field of a u rule may be quoted",
                            number,
                            position
                        );
                    }
                }
                if !sysusers_name_ok(fields[1]) {
                    bail!(
                        "line {} has group name {}; expected [a-zA-Z_][a-zA-Z0-9_-]{{0,30}}",
                        number,
                        fields[1]
                    );
                }
                if is_privileged_group(fields[1]) {
                    bail!("line {} declares privileged group {}", number, fields[1]);
                }
                if let Some(id) = fields.get(2) {
                    if !sysusers_id_ok(id) {
                        bail!(
                            "line {} has ID field {}; expected -, a numeric ID, or uid:gid",
                            number,
                            id
                        );
                    }
                }
            }
            "m" => {
                if fields.len() != 3 {
                    bail!(
                        "line {} is an m rule with {} fields; expected 3",
                        number,
                        fields.len()
                    );
                }
                for (position, token) in line.tokens.iter().enumerate() {
                    if token.quoted {
                        bail!(
                            "line {} has a quoted field at position {}; m fields may not be quoted",
                            number,
                            position
                        );
                    }
                }
                if !sysusers_name_ok(fields[1]) {
                    bail!(
                        "line {} has user name {}; expected [a-zA-Z_][a-zA-Z0-9_-]{{0,30}}",
                        number,
                        fields[1]
                    );
                }
                if !sysusers_name_ok(fields[2]) {
                    bail!(
                        "line {} has group name {}; expected [a-zA-Z_][a-zA-Z0-9_-]{{0,30}}",
                        number,
                        fields[2]
                    );
                }
                for field in [fields[1], fields[2]] {
                    if is_privileged_group(field) {
                        bail!("line {} references privileged group {field}", number);
                    }
                }
            }
            "r" => {
                if fields.len() != 3 {
                    bail!(
                        "line {} is an r rule with {} fields; expected 3",
                        number,
                        fields.len()
                    );
                }
                for (position, token) in line.tokens.iter().enumerate() {
                    if token.quoted {
                        bail!(
                            "line {} has a quoted field at position {}; r fields may not be quoted",
                            number,
                            position
                        );
                    }
                }
                if fields[1] != "-" {
                    bail!(
                        "line {} has range user field {}; only - is allowed",
                        number,
                        fields[1]
                    );
                }
                let numeric =
                    |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
                match fields[2].split_once('-') {
                    Some((low, high)) => {
                        if !numeric(low) || !numeric(high) {
                            bail!(
                                "line {} has range {}; expected a number or number-number",
                                number,
                                fields[2]
                            );
                        }
                    }
                    None => {
                        if !numeric(fields[2]) {
                            bail!(
                                "line {} has range {}; expected a number or number-number",
                                number,
                                fields[2]
                            );
                        }
                    }
                }
            }
            other => {
                bail!(
                    "line {} uses rule type {other}; only u, g, m, r, u!, and g! are allowed",
                    number
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn sysusers_config_is_allowed(text: &str) -> Result<()> {
    sysusers_config_rules(text)
}

pub(crate) fn tmpfiles_config_is_allowed(text: &str) -> Result<()> {
    tmpfiles_config_dir_rules(text).map(|_| ())
}
