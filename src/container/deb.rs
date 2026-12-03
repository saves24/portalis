//! Reads package metadata from a `.deb` control file.

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::path::Path;

use super::depends::parse_depends;
use super::plan::PackageMetadata;

pub(crate) fn is_deb(archive: &Path) -> bool {
    read_metadata(archive).is_ok()
}

pub(crate) fn read_metadata(archive: &Path) -> Result<PackageMetadata> {
    let work = tempfile::tempdir().with_context(|| "creating a control-file directory")?;
    let text = crate::distro::deb::control_text(archive, work.path())?
        .ok_or_else(|| anyhow::anyhow!("{} holds no control archive", archive.display()))?;
    metadata_from_control(&text)
}

pub(crate) fn metadata_from_control(text: &str) -> Result<PackageMetadata> {
    let fields = parse_control(text)?;
    let name = fields
        .get("Package")
        .ok_or_else(|| anyhow::anyhow!("the control file has no Package field"))?;
    let version = fields
        .get("Version")
        .ok_or_else(|| anyhow::anyhow!("the control file has no Version field"))?;
    if !crate::recipe::valid_package_name(name) {
        bail!("the control file has an invalid Package field: {name:?}");
    }
    if version.is_empty()
        || version.contains('/')
        || version.contains('\\')
        || version.contains("..")
        || version.chars().any(char::is_control)
    {
        bail!("the control file has an invalid Version field");
    }
    let mut depends = Vec::new();
    for field in ["Pre-Depends", "Depends"] {
        if let Some(value) = fields.get(field) {
            depends.extend(parse_depends(value).with_context(|| format!("parsing {field}"))?);
        }
    }
    Ok(PackageMetadata {
        name: name.clone(),
        version: version.clone(),
        depends,
    })
}

fn parse_control(text: &str) -> Result<BTreeMap<String, String>> {
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.starts_with(' ') {
            let Some(name) = current.as_ref() else {
                bail!("a control continuation line has no field");
            };
            let value = fields
                .get_mut(name)
                .ok_or_else(|| anyhow::anyhow!("the control field {name} disappeared"))?;
            value.push(' ');
            value.push_str(line.trim());
            continue;
        }
        current = None;
        if line.trim().is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            bail!("invalid control line: {line:?}");
        };
        let name = name.trim().to_string();
        if fields.contains_key(&name) {
            bail!("duplicate control field: {name}");
        }
        fields.insert(name.clone(), value.trim().to_string());
        current = Some(name);
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_package_version_and_dependencies() {
        let metadata = metadata_from_control(
            "Package: less\nVersion: 590-2\nDepends: libc6 (>= 2.34), libtinfo6\n",
        )
        .unwrap();
        assert_eq!(metadata.name, "less");
        assert_eq!(metadata.version, "590-2");
        assert_eq!(metadata.depends.len(), 2);
    }

    #[test]
    fn joins_continuation_lines() {
        let metadata =
            metadata_from_control("Package: app\nVersion: 1\nDepends: libc6,\n libtinfo6\n")
                .unwrap();
        assert_eq!(metadata.depends.len(), 2);
        assert_eq!(metadata.depends[1].alternatives[0].package, "libtinfo6");
    }

    #[test]
    fn rejects_missing_required_fields() {
        assert!(metadata_from_control("Version: 1\n").is_err());
        assert!(metadata_from_control("Package: app\n").is_err());
    }

    #[test]
    fn rejects_duplicate_fields() {
        assert!(metadata_from_control("Package: app\nPackage: other\nVersion: 1\n").is_err());
    }
}
