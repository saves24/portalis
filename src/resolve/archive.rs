use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};

use super::versions::{version_from_file, ARCH_SEGMENTS};
use crate::paths::Paths;
use crate::recipe;
use crate::{derive, paths, util};

pub(super) fn trusted_sidecar(path: &std::path::Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    metadata.file_type().is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
}


pub(super) fn archive_identity(target: &str) -> Result<(std::path::PathBuf, String)> {
    let path = std::path::Path::new(target);
    if !path.exists() {
        return Err(crate::error::Coded::new(
            crate::error::Code::InputMissing,
            format!(
                "install requires an archive path (no such file: {})",
                path.display()
            ),
        )
        .into());
    }
    if !path.is_file() {
        return Err(crate::error::Coded::new(
            crate::error::Code::InputMissing,
            format!("{} is not a regular file", path.display()),
        )
        .into());
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} has no file name", path.display()))?
        .to_string_lossy()
        .to_string();
    Ok((path.to_path_buf(), file_name))
}

type RecipeMatch = (String, PathBuf, bool);
type RecipeScan = (
    Option<(String, PathBuf)>,
    Vec<RecipeMatch>,
    Vec<(String, PathBuf, String)>,
);
type SidecarRecipe = (recipe::Recipe, PathBuf);

pub(super) fn sidecar_recipe(archive: &std::path::Path) -> Result<Option<(String, PathBuf)>> {
    let Some(parent) = archive.parent() else {
        return Ok(None);
    };
    let file_name = archive
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow::anyhow!("{} has no file name", archive.display()))?;
    let mut directories = vec![parent.to_path_buf()];
    for entry in std::fs::read_dir(parent)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            directories.push(entry.path());
        }
    }
    let mut matches = Vec::new();
    for directory in directories {
        for entry in std::fs::read_dir(&directory)? {
            let entry = entry?;
            if entry.path().extension().and_then(|value| value.to_str()) != Some("port")
                || !entry.file_type()?.is_file()
                || !trusted_sidecar(&entry.path())
            {
                continue;
            }
            let Ok(recipe) = recipe::Recipe::load(&entry.path()) else {
                continue;
            };
            if recipe.source.file == file_name {
                matches.push((recipe.package.name, entry.path()));
            }
        }
    }
    if matches.len() > 1 {
        bail!(
            "multiple declaration sidecars match {}; refusing to choose one",
            archive.display()
        );
    }
    Ok(matches.pop())
}

pub(crate) fn sidecar_recipe_for(archive: &std::path::Path) -> Result<Option<recipe::Recipe>> {
    let Some((_name, path)) = sidecar_recipe(archive)? else {
        return Ok(None);
    };
    let recipe = recipe::Recipe::load(&path)?;
    let sha = util::sha256_file(archive)?;
    if recipe.source.sha256 != sha {
        anyhow::bail!(
            "declaration {} does not match {}; run `moirse config set` again",
            path.display(),
            archive.display()
        );
    }
    Ok(Some(recipe))
}

pub(super) fn archive_version(file_name: &str, package: &str) -> Option<String> {
    if file_name.to_ascii_lowercase().ends_with(".deb") {
        let stem = file_name.strip_suffix(".deb").unwrap_or(file_name);
        if let Some((name, version)) = derive::split_deb_name(stem) {
            if name == package {
                return Some(version);
            }
        }
        let rest = stem.strip_prefix(&format!("{package}-"))?;
        let rest = match rest.rsplit_once('-') {
            Some((head, tail)) if ARCH_SEGMENTS.contains(&tail) => head,
            _ => rest,
        };
        return (!rest.is_empty()
            && rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-')))
        .then(|| rest.to_string());
    }
    version_from_file(file_name, package)
}

pub(super) fn scan_recipes(paths: &Paths, file_name: &str) -> Result<RecipeScan> {
    let mut exact: Option<(String, PathBuf)> = None;
    let mut prefixed: Vec<(String, PathBuf, String)> = Vec::new();
    let mut broken: Vec<(String, PathBuf, String)> = Vec::new();
    let entries = match std::fs::read_dir(paths.recipes()) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((None, Vec::new(), Vec::new()));
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", paths.recipes().display()))
        }
    };
    for entry in entries {
        let entry = entry?;
        let recipe_path = entry.path();
        if recipe_path.extension().and_then(|e| e.to_str()) != Some(paths::RECIPE_EXTENSION) {
            continue;
        }
        let recipe = match recipe::Recipe::load(&recipe_path) {
            Ok(recipe) => recipe,
            Err(error) => {
                let stem = recipe_path
                    .file_stem()
                    .map(|stem| stem.to_string_lossy().to_string())
                    .unwrap_or_default();
                broken.push((stem, recipe_path.clone(), format!("{error:#}")));
                crate::util::warn(format_args!(
                    "skipping {}: {error:#}",
                    recipe_path.display()
                ));
                continue;
            }
        };
        if recipe.source.file == file_name {
            if let Some((existing, existing_path)) = &exact {
                if existing != &recipe.package.name {
                    bail!(
                        "{} and {} both pin {}; refusing to choose one",
                        existing_path.display(),
                        recipe_path.display(),
                        file_name
                    );
                }
            } else {
                exact = Some((recipe.package.name.clone(), recipe_path.clone()));
            }
        }
        if file_name.starts_with(&format!("{}-", recipe.package.name))
            || (file_name.to_ascii_lowercase().ends_with(".deb")
                && file_name.starts_with(&format!("{}_", recipe.package.name)))
        {
            prefixed.push((
                recipe.package.name.clone(),
                recipe_path.clone(),
                recipe.package.version.clone(),
            ));
        }
    }
    // exact version first, then the longest matching package name
    let mut matching: Vec<RecipeMatch> = prefixed
        .into_iter()
        .filter_map(|(name, path, version)| {
            let archive_version = archive_version(file_name, &name)?;
            let exact = archive_version == version;
            // another release of the same package: its version starts with a digit
            if !exact && !archive_version.starts_with(|c: char| c.is_ascii_digit()) {
                return None;
            }
            Some((name, path, exact))
        })
        .collect();
    matching
        .sort_by_key(|(name, _, exact)| (std::cmp::Reverse(*exact), std::cmp::Reverse(name.len())));
    Ok((exact, matching, broken))
}

pub(super) fn select_recipe(
    paths: &Paths,
    file_name: &str,
    archive: &std::path::Path,
    exact: Option<(String, PathBuf)>,
    matching: Vec<RecipeMatch>,
    broken: &[(String, PathBuf, String)],
) -> Result<Option<(String, PathBuf)>> {
    if let Some(found) = exact.or_else(|| {
        matching
            .into_iter()
            .next()
            .map(|(name, path, _)| (name, path))
    }) {
        return Ok(Some(found));
    }
    let archive_stem = archive
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_string())
        .unwrap_or_default();
    let wanted = derive::split_name(&archive_stem).map(|(name, _)| name);
    for (stem, recipe_path, error) in broken {
        let archive_matches =
            archive_stem == *stem || archive_stem.starts_with(&format!("{stem}_"));
        if wanted.as_deref() == Some(stem.as_str()) || archive_matches {
            bail!(
                "the recipe {} for this archive does not load: {error}",
                recipe_path.display()
            );
        }
    }
    if std::fs::read_dir(paths.recipes())
        .map(|entries| {
            entries
                .flatten()
                .any(|entry| entry.path().extension().and_then(|e| e.to_str()) == Some("toml"))
        })
        .unwrap_or(false)
    {
        bail!(
            "no recipe matches {file_name}; {} holds only *.toml recipes, which this version no longer reads (rewrite them in the .port format)",
            paths.recipes().display()
        );
    }
    Ok(None)
}
