//! RPM dependency parsing.

use crate::distro::dependency::{build_dependency, split_version};
use crate::store::depends::{Alternative, Dependency};

pub(crate) fn parse_requires(text: &str) -> Vec<Dependency> {
    text.lines().filter_map(parse_require).collect()
}

pub(super) fn identity_capability_satisfied(package: &str) -> bool {
    if let Some(name) = package
        .strip_prefix("user(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        return crate::archive::host_user_exists(name);
    }
    if let Some(name) = package
        .strip_prefix("group(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        return crate::archive::host_group_exists(name);
    }
    false
}

pub(super) fn parse_require(line: &str) -> Option<Dependency> {
    let line = line.trim();
    if line.is_empty()
        || line.starts_with("rpmlib(")
        || line.starts_with("filesystem(")
        || line.starts_with("group(")
        || line.starts_with("user(")
        || line.starts_with('(')
    {
        return None;
    }
    if line.starts_with('/') {
        let package = line.split_whitespace().next().unwrap_or(line);
        return Some(Dependency {
            alternatives: vec![Alternative {
                package: package.to_string(),
                constraint: None,
                architectures: Vec::new(),
                profiles: Vec::new(),
            }],
        });
    }
    if line.starts_with("lib") && line.contains(".so") {
        return None;
    }
    if line.contains('(') {
        let package = line.split_whitespace().next().unwrap_or(line);
        if !package.starts_with("user(")
            && !package.starts_with("group(")
            && crate::recipe::PackageName::parse(package).is_err()
        {
            return None;
        }
        return Some(Dependency {
            alternatives: vec![Alternative {
                package: package.to_string(),
                constraint: None,
                architectures: Vec::new(),
                profiles: Vec::new(),
            }],
        });
    }
    let (package, operator, version) = split_version(line);
    build_dependency(package, operator, version)
}
