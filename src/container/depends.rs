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
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_an_empty_field() {
        assert_eq!(parse_depends("  ").unwrap(), Vec::new());
    }

    #[test]
    fn parses_plain_and_versioned_dependencies() {
        let deps = parse_depends("libc6 (>= 2.34), zlib1g").unwrap();
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[0].alternatives[0].package, "libc6");
        assert_eq!(
            deps[0].alternatives[0].constraint,
            Some(VersionConstraint {
                op: VersionOp::AfterOrEqual,
                version: "2.34".into()
            })
        );
        assert_eq!(deps[1].alternatives[0].package, "zlib1g");
        assert_eq!(deps[1].alternatives[0].constraint, None);
    }

    #[test]
    fn parses_alternatives() {
        let deps = parse_depends("default-mta | mail-transport-agent").unwrap();
        assert_eq!(deps.len(), 1);
        assert_eq!(
            deps[0]
                .alternatives
                .iter()
                .map(|item| item.package.as_str())
                .collect::<Vec<_>>(),
            vec!["default-mta", "mail-transport-agent"]
        );
    }

    #[test]
    fn keeps_architecture_qualifiers_and_restrictions() {
        let deps = parse_depends("python3:any [amd64 !i386]").unwrap();
        let alternative = &deps[0].alternatives[0];
        assert_eq!(alternative.package, "python3:any");
        assert_eq!(alternative.architectures, vec!["amd64", "!i386"]);
    }

    #[test]
    fn parses_build_profiles() {
        let deps = parse_depends("libssl-dev <!nocheck>").unwrap();
        assert_eq!(deps[0].alternatives[0].profiles, vec!["!nocheck"]);
    }

    #[test]
    fn parses_all_version_operators() {
        for (text, op) in [
            ("a (<< 1)", VersionOp::StrictlyBefore),
            ("a (<= 1)", VersionOp::BeforeOrEqual),
            ("a (= 1)", VersionOp::Exactly),
            ("a (>= 1)", VersionOp::AfterOrEqual),
            ("a (>> 1)", VersionOp::StrictlyAfter),
        ] {
            let parsed = parse_depends(text).unwrap();
            let constraint = parsed[0].alternatives[0].constraint.clone().unwrap();
            assert_eq!(constraint.op, op);
        }
    }

    #[test]
    fn rejects_missing_names_and_unbalanced_text() {
        assert!(parse_depends(" (>= 1)").is_err());
        assert!(parse_depends("foo (>= 1").is_err());
        assert!(parse_depends("foo,,bar").is_err());
        assert!(parse_depends("foo || bar").is_err());
    }

    #[test]
    fn rejects_invalid_package_names() {
        assert!(parse_depends("-bad").is_err());
        assert!(parse_depends("bad/name").is_err());
        assert!(parse_depends("bad:").is_err());
    }

    #[test]
    fn applies_architecture_and_build_profile_restrictions() {
        let parsed = parse_depends("foo [amd64 !i386] <!nocheck>").unwrap();
        let alternative = &parsed[0].alternatives[0];
        let profiles = std::collections::BTreeSet::new();
        assert!(applies_to(alternative, "amd64", &profiles));
        assert!(!applies_to(alternative, "i386", &profiles));
        let profiles = ["nocheck".to_string()].into_iter().collect();
        assert!(!applies_to(alternative, "amd64", &profiles));
    }
}
