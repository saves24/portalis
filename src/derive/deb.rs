use anyhow::Result;
use std::path::Path;

use super::naming::{plain, strip_epoch, version_ok};

/// Reads the `Version:` and `Package:` fields of a `.deb` control file.
pub(super) fn deb_control(archive: &Path, work: &Path) -> Result<Option<(String, String)>> {
    let Some(text) = crate::distro::deb::control_text(archive, work)? else {
        return Ok(None);
    };
    let mut name = None;
    let mut version = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Package:") {
            name = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("Version:") {
            version = Some(rest.trim().to_string());
        }
    }
    match (name, version) {
        (Some(name), Some(version)) if plain(&name) && version_ok(&version) => {
            Ok(Some((name, strip_epoch(&version))))
        }
        _ => Ok(None),
    }
}
