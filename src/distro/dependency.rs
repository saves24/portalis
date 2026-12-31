use crate::store::depends::{Alternative, Dependency, VersionConstraint, VersionOp};

pub(crate) fn split_version(text: &str) -> (&str, Option<&str>, Option<&str>) {
    for operator in [">=", "<=", "=~", "~", "=", ">", "<", "!"] {
        if let Some((package, version)) = text.split_once(operator) {
            let package = package.trim();
            let version = version.trim();
            if !package.is_empty() && !version.is_empty() {
                return (package, Some(operator), Some(version));
            }
        }
    }
    (text, None, None)
}

pub(crate) fn build_dependency(
    package: &str,
    operator: Option<&str>,
    version: Option<&str>,
) -> Option<Dependency> {
    if crate::recipe::PackageName::parse(package).is_err() {
        return None;
    }
    let constraint = match (operator, version) {
        (Some(operator), Some(version)) => Some(VersionConstraint {
            op: match operator {
                ">=" => VersionOp::AfterOrEqual,
                "<=" => VersionOp::BeforeOrEqual,
                "=" => VersionOp::Exactly,
                ">" => VersionOp::StrictlyAfter,
                "<" => VersionOp::StrictlyBefore,
                _ => return None,
            },
            version: version.to_string(),
        }),
        _ => None,
    };
    Some(Dependency {
        alternatives: vec![Alternative {
            package: package.to_string(),
            constraint,
            architectures: Vec::new(),
            profiles: Vec::new(),
        }],
    })
}
