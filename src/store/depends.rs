use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// One alternative in a Debian dependency group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Alternative {
    pub(crate) package: String,
    pub(crate) constraint: Option<VersionConstraint>,
    pub(crate) architectures: Vec<String>,
    pub(crate) profiles: Vec<String>,
}

pub(crate) fn applies_to(
    alternative: &Alternative,
    architecture: &str,
    profiles: &std::collections::BTreeSet<String>,
) -> bool {
    let positives: Vec<_> = alternative
        .architectures
        .iter()
        .filter(|item| !item.starts_with('!'))
        .collect();
    let architecture_included = positives.is_empty()
        || positives
            .iter()
            .any(|item| architecture_matches(item, architecture));
    let architecture_excluded = alternative
        .architectures
        .iter()
        .filter_map(|item| item.strip_prefix('!'))
        .any(|item| architecture_matches(item, architecture));
    if !architecture_included || architecture_excluded {
        return false;
    }

    alternative
        .profiles
        .iter()
        .all(|item| match item.strip_prefix('!') {
            Some(profile) => !profiles.contains(profile),
            None => profiles.contains(item),
        })
}

fn architecture_matches(pattern: &str, architecture: &str) -> bool {
    pattern == "any"
        || pattern == architecture
        || (pattern == "linux-any" && cfg!(target_os = "linux"))
        || pattern
            .strip_prefix("any-")
            .is_some_and(|cpu| cpu == architecture)
        || (pattern.ends_with("-any")
            && pattern
                .strip_suffix("-any")
                .is_some_and(|os| os == std::env::consts::OS))
}

/// One `Depends` or `Pre-Depends` field group.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(crate) struct Dependency {
    pub(crate) alternatives: Vec<Alternative>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VersionConstraint {
    pub(crate) op: VersionOp,
    pub(crate) version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum VersionOp {
    StrictlyBefore,
    BeforeOrEqual,
    Exactly,
    AfterOrEqual,
    StrictlyAfter,
}

/// The bare package name of a dependency spec, before any `:` qualifier.
pub(crate) fn base_package_name(name: &str) -> &str {
    name.split(':').next().unwrap_or(name)
}

/// True when one of the `provides` strings declares the bare name `requested`.
/// Each provide entry is reduced to its name part (the ` (…)` version suffix,
/// if any, is dropped) and compared with `base_package_name`, case-sensitively.
pub(crate) fn package_provides(provides: &[String], requested: &str) -> bool {
    provides.iter().any(|provide| {
        let name = provide.split('(').next().unwrap_or(provide).trim();
        base_package_name(name) == requested
    })
}

/// True when one alternative of `dependency` provides the bare name
/// `requested`. Without a constraint, any alternative with the bare name
/// matches; with a constraint, the alternative must carry an `=` constraint
/// whose version satisfies the requested constraint under `format`'s native
/// semantics.
pub(crate) fn alternatives_provide(
    dependency: &Dependency,
    requested: &str,
    constraint: Option<&VersionConstraint>,
    format: crate::store::PackageFormat,
) -> Result<bool> {
    for alternative in &dependency.alternatives {
        if base_package_name(&alternative.package) != requested {
            continue;
        }
        let Some(requested) = constraint else {
            return Ok(true);
        };
        let Some(provided) = alternative.constraint.as_ref() else {
            continue;
        };
        if provided.op == VersionOp::Exactly
            && version_satisfies(format, &provided.version, requested)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Evaluates a version constraint with the native semantics of the
/// package format. Unknown formats are an error, never a generic fallback.
pub(crate) fn version_satisfies(
    format: crate::store::PackageFormat,
    version: &str,
    constraint: &VersionConstraint,
) -> Result<bool> {
    match format {
        crate::store::PackageFormat::Deb => {
            crate::store::host::dpkg::version_matches(version, constraint)
        }
        crate::store::PackageFormat::Rpm => {
            crate::distro::rpm::RpmHost::version_matches(version, constraint)
        }
        crate::store::PackageFormat::Arch => {
            crate::distro::pacman::PacmanHost::version_matches(version, constraint)
        }
    }
}

/// Maps a constraint operator onto the result of a native version comparison.
pub(crate) fn constraint_matches(op: VersionOp, ordering: std::cmp::Ordering) -> bool {
    match op {
        VersionOp::StrictlyBefore => ordering == std::cmp::Ordering::Less,
        VersionOp::BeforeOrEqual => {
            matches!(ordering, std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
        }
        VersionOp::Exactly => ordering == std::cmp::Ordering::Equal,
        VersionOp::AfterOrEqual => {
            matches!(ordering, std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
        }
        VersionOp::StrictlyAfter => ordering == std::cmp::Ordering::Greater,
    }
}

/// Orders two versions with the native comparison of `format`.
pub(crate) fn version_order(
    format: crate::store::PackageFormat,
    left: &str,
    right: &str,
) -> Result<std::cmp::Ordering> {
    match format {
        crate::store::PackageFormat::Deb => crate::store::host::dpkg::version_compare(left, right),
        crate::store::PackageFormat::Rpm => {
            crate::distro::rpm::RpmHost::version_compare(left, right)
        }
        crate::store::PackageFormat::Arch => {
            crate::distro::pacman::PacmanHost::version_compare(left, right)
        }
    }
}

/// Parses a Debian `Depends` or `Pre-Depends` field.
pub(crate) fn parse_depends(input: &str) -> Result<Vec<Dependency>> {
    let input = input.trim();
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut dependencies = Vec::new();
    for group in split_top_level(input, ',')? {
        let group = group.trim();
        if group.is_empty() {
            bail!("a dependency group is empty");
        }
        dependencies.push(parse_group(group)?);
    }
    Ok(dependencies)
}

fn parse_group(group: &str) -> Result<Dependency> {
    let mut alternatives = Vec::new();
    for part in split_top_level(group, '|')? {
        let part = part.trim();
        if part.is_empty() {
            bail!("a dependency alternative is empty");
        }
        alternatives.push(parse_alternative(part)?);
    }
    Ok(Dependency { alternatives })
}

fn parse_alternative(text: &str) -> Result<Alternative> {
    let mut rest = text.trim();
    let name_end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '(' | '[' | '<'))
        .unwrap_or(rest.len());
    let package = &rest[..name_end];
    if package.is_empty() {
        bail!("a dependency is missing a package name");
    }
    validate_package(package)?;
    rest = rest[name_end..].trim_start();

    let mut constraint = None;
    if rest.starts_with('(') {
        let end = matching(rest, '(', ')')?;
        let body = rest[1..end].trim();
        if body.is_empty() {
            bail!("the version constraint for {package} is empty");
        }
        constraint = Some(parse_constraint(body)?);
        rest = rest[end + 1..].trim_start();
    }

    let mut architectures = Vec::new();
    if rest.starts_with('[') {
        let end = matching(rest, '[', ']')?;
        architectures = parse_architectures(&rest[1..end], package)?;
        rest = rest[end + 1..].trim_start();
    }

    let mut profiles = Vec::new();
    if rest.starts_with('<') {
        let end = matching(rest, '<', '>')?;
        profiles = parse_profiles(&rest[1..end], package)?;
        rest = rest[end + 1..].trim_start();
    }

    if !rest.is_empty() {
        bail!("unexpected text after dependency {package}: {rest:?}");
    }

    Ok(Alternative {
        package: package.to_string(),
        constraint,
        architectures,
        profiles,
    })
}

pub(crate) fn validate_package(package: &str) -> Result<()> {
    let (name, qualifier) = match package.split_once(':') {
        Some((name, qualifier)) => (name, Some(qualifier)),
        None => (package, None),
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        bail!("a dependency is missing a package name");
    };
    if !first.is_ascii_alphanumeric() {
        bail!("invalid package name: {package:?}");
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.' | '_')) {
        bail!("invalid package name: {package:?}");
    }
    if let Some(qualifier) = qualifier {
        if qualifier.is_empty()
            || !qualifier
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            bail!("invalid architecture qualifier in {package:?}");
        }
    }
    Ok(())
}

fn parse_constraint(body: &str) -> Result<VersionConstraint> {
    let (op, rest) = if let Some(rest) = body.strip_prefix("<<") {
        (VersionOp::StrictlyBefore, rest)
    } else if let Some(rest) = body.strip_prefix("<=") {
        (VersionOp::BeforeOrEqual, rest)
    } else if let Some(rest) = body.strip_prefix(">=") {
        (VersionOp::AfterOrEqual, rest)
    } else if let Some(rest) = body.strip_prefix(">>") {
        (VersionOp::StrictlyAfter, rest)
    } else if let Some(rest) = body.strip_prefix('=') {
        (VersionOp::Exactly, rest)
    } else if let Some(rest) = body.strip_prefix('<') {
        (VersionOp::StrictlyBefore, rest)
    } else if let Some(rest) = body.strip_prefix('>') {
        (VersionOp::StrictlyAfter, rest)
    } else {
        bail!("a version constraint must start with an operator: {body:?}");
    };
    let version = rest.trim();
    if version.is_empty()
        || !version.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '+' | '.' | '~' | ':' | '-')
        })
        || version.starts_with('-')
    {
        bail!("invalid Debian version constraint: {body:?}");
    }
    Ok(VersionConstraint {
        op,
        version: version.to_string(),
    })
}

fn parse_architectures(body: &str, package: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for item in body.split_whitespace() {
        let name = item.strip_prefix('!').unwrap_or(item);
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            bail!("invalid architecture restriction for {package}: {item:?}");
        }
        out.push(item.to_string());
    }
    if out.is_empty() {
        bail!("the architecture restriction for {package} is empty");
    }
    Ok(out)
}

fn parse_profiles(body: &str, package: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for item in body.split_whitespace() {
        let name = item.strip_prefix('!').unwrap_or(item);
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            bail!("invalid build profile for {package}: {item:?}");
        }
        out.push(item.to_string());
    }
    if out.is_empty() {
        bail!("the build profile for {package} is empty");
    }
    Ok(out)
}

fn matching(text: &str, open: char, close: char) -> Result<usize> {
    let mut depth = 0usize;
    for (index, c) in text.char_indices() {
        if c == open {
            depth += 1;
        } else if c == close {
            if depth == 0 {
                bail!("unbalanced {close:?} in {text:?}");
            }
            depth -= 1;
            if depth == 0 {
                return Ok(index);
            }
        }
    }
    bail!("unbalanced {open:?} in {text:?}")
}

fn split_top_level(text: &str, delimiter: char) -> Result<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut parens = 0usize;
    let mut brackets = 0usize;
    for (index, c) in text.char_indices() {
        match c {
            '(' => parens += 1,
            ')' => {
                if parens == 0 {
                    bail!("unbalanced \")\" in {text:?}");
                }
                parens -= 1;
            }
            '[' => brackets += 1,
            ']' => {
                if brackets == 0 {
                    bail!("unbalanced \"]\" in {text:?}");
                }
                brackets -= 1;
            }
            c if c == delimiter && parens == 0 && brackets == 0 => {
                parts.push(&text[start..index]);
                start = index + c.len_utf8();
            }
            _ => {}
        }
    }
    if parens != 0 || brackets != 0 {
        bail!("unbalanced delimiters in {text:?}");
    }
    parts.push(&text[start..]);
    Ok(parts)
}

