//! Package-provided Application Group declaration (`/usr/lib/portalis/group.toml`).

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

use super::model::{validate_group_name, Role};

pub(crate) const DECLARATION_PATH: &str = "/usr/lib/portalis/group.toml";
const MAX_DECLARATION: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Declaration {
    pub(crate) schema: u32,
    pub(crate) name: String,
    pub(crate) role: Role,
    pub(crate) required: Vec<String>,
    pub(crate) optional: Vec<String>,
    pub(crate) units: Vec<String>,
}

fn token(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(trimmed);
    if unquoted.is_empty() || unquoted.len() > 128 {
        return None;
    }
    Some(unquoted.to_string())
}

fn name_list(value: &str, what: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let unquoted = value
        .trim()
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(value.trim());
    for part in unquoted.split_whitespace() {
        if !validate_group_name(part) {
            bail!("invalid {what} entry in group declaration: {part:?}");
        }
        if !out.iter().any(|existing| existing == part) {
            out.push(part.to_string());
        }
    }
    Ok(out)
}

pub(crate) fn parse(text: &str) -> Result<Declaration> {
    let mut schema: Option<u32> = None;
    let mut name: Option<String> = None;
    let mut role: Option<Role> = None;
    let mut required: Vec<String> = Vec::new();
    let mut optional: Vec<String> = Vec::new();
    let mut units: Vec<String> = Vec::new();
    let mut saw_required = false;
    let mut saw_optional = false;
    let mut saw_units = false;
    for (number, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            bail!(
                "group declaration line {}: expected key = value",
                number + 1
            );
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "schema" => {
                schema = Some(value.parse::<u32>().map_err(|_| {
                    anyhow::anyhow!("group declaration line {}: invalid schema", number + 1)
                })?);
            }
            "name" => name = token(value),
            "role" => role = Role::parse(&token(value).unwrap_or_default()),
            "required" => {
                saw_required = true;
                required = name_list(value, "required")?;
            }
            "optional" => {
                saw_optional = true;
                optional = name_list(value, "optional")?;
            }
            "units" => {
                saw_units = true;
                units = name_list(value, "units")?;
            }
            other => bail!("group declaration line {}: unknown key {other}", number + 1),
        }
    }
    let schema = schema.ok_or_else(|| anyhow::anyhow!("group declaration: missing schema"))?;
    if schema != 1 {
        bail!("group declaration: unsupported schema {schema}");
    }
    let name = name.ok_or_else(|| anyhow::anyhow!("group declaration: missing name"))?;
    if !validate_group_name(&name) {
        bail!("group declaration: invalid group name {name:?}");
    }
    let role = role.ok_or_else(|| anyhow::anyhow!("group declaration: missing role"))?;
    match role {
        Role::Main => {
            if required.is_empty() && optional.is_empty() {
                bail!("group declaration: main must declare at least one member");
            }
            for item in &required {
                if optional.contains(item) {
                    bail!("group declaration: member {item} is both required and optional");
                }
            }
        }
        Role::Support => {
            if saw_required || saw_optional {
                bail!("group declaration: support members do not declare required/optional");
            }
        }
    }
    let _ = saw_units;
    Ok(Declaration {
        schema,
        name,
        role,
        required,
        optional,
        units,
    })
}

/// Reads the declaration shipped inside a store root, if any.
pub(crate) fn read_for_root(root: &Path) -> Result<Option<Declaration>> {
    let path = root.join(DECLARATION_PATH.trim_start_matches('/'));
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("inspecting {}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!("group declaration {} is not a regular file", path.display());
    }
    if meta.len() > MAX_DECLARATION {
        bail!("group declaration {} is too large", path.display());
    }
    let body = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let declaration =
        parse(&body).with_context(|| format!("invalid group declaration in {}", path.display()))?;
    Ok(Some(declaration))
}

#[cfg(test)]
mod tests;
