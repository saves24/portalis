use anyhow::Result;
use std::path::Path;

use super::naming::{plain, strip_epoch, version_ok};

/// Package identity and host-install compatibility notes from a control file.
pub(super) struct DebControl {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) depends: Vec<String>,
    pub(super) maintainer_scripts: Vec<String>,
}

/// Reads the package fields and notes Debian data a host install does not apply.
pub(super) fn deb_control(archive: &Path, work: &Path) -> Result<Option<DebControl>> {
    let Some(info) = crate::distro::deb::control_info(archive, work)? else {
        return Ok(None);
    };
    let name = control_field(&info.text, "Package");
    let version = control_field(&info.text, "Version");
    match (name, version) {
        (Some(name), Some(version)) if plain(&name) && version_ok(&version) => {
            let depends = ["Pre-Depends", "Depends"]
                .into_iter()
                .filter_map(|field| control_field(&info.text, field))
                .collect();
            Ok(Some(DebControl {
                name,
                version: strip_epoch(&version),
                depends,
                maintainer_scripts: info.maintainer_scripts,
            }))
        }
        _ => Ok(None),
    }
}

/// Reads a field, joining the continuation lines Debian uses for long values.
fn control_field(text: &str, wanted: &str) -> Option<String> {
    let mut value: Option<String> = None;
    let mut in_wanted = false;
    for line in text.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            if in_wanted {
                if let Some(value) = value.as_mut() {
                    if !value.is_empty() {
                        value.push(' ');
                    }
                    value.push_str(line.trim());
                }
            }
            continue;
        }
        if line.trim().is_empty() {
            in_wanted = false;
            continue;
        }
        let Some((name, rest)) = line.split_once(':') else {
            in_wanted = false;
            continue;
        };
        let name = name.trim();
        in_wanted = name == wanted;
        if in_wanted {
            value = Some(rest.trim().to_string());
        }
    }
    value
}

#[cfg(test)]
mod tests {
    use super::control_field;

    #[test]
    fn joins_multiline_dependency_fields() {
        let control = "Package: app\nVersion: 1.0\nDepends: libc6 (>= 2.34),\n libtinfo6\n";
        assert_eq!(
            control_field(control, "Depends").as_deref(),
            Some("libc6 (>= 2.34), libtinfo6")
        );
    }

    #[test]
    fn ignores_continuations_of_other_fields() {
        let control = "Package: app\nVersion: 1.0\nDescription: first\n second\n";
        assert_eq!(control_field(control, "Version").as_deref(), Some("1.0"));
        assert_eq!(control_field(control, "Depends"), None);
    }
}
