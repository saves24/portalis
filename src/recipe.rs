mod manifest;
mod parse;
mod types;

pub use manifest::{BuildManifest, ManifestDir, ManifestFile};
pub(crate) use types::{known_key, usable_group_name};
pub use types::{Build, Install, PackageInfo, Recipe, Source};

/// Characters a package name may carry through the filesystem and launcher.
pub(crate) fn valid_package_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '.'))
}

#[cfg(test)]
mod tests;
