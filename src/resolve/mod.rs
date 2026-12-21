//! Turning what the caller asked for into the recipe and paths an install uses.
use crate::cli::InstallNames;
use crate::paths::Paths;
use crate::recipe;
use crate::{derive, util};

use anyhow::{bail, Context, Result};

mod archive;
mod bare_elf;
mod recipes;
mod versions;

pub(crate) use versions::{compare_versions, ARCH_SEGMENTS};

use archive::archive_identity;
use bare_elf::{import_bare_elf, is_bare_elf};
use recipes::import_source_recipe;

type AutomaticRecipe = (recipe::Recipe, std::path::PathBuf);
type ResolvedTarget = (String, Option<derive::Derived>, Option<AutomaticRecipe>);

pub(crate) fn resolve_target(paths: &Paths, target: &str) -> Result<ResolvedTarget> {
    resolve_target_from(
        paths,
        target,
        std::path::Path::new(target),
        &InstallNames::default(),
    )
}

/// Resolves an automatic build configuration while reading package content from
/// a stable private copy. The copy is what the caller must keep until install
/// finishes.
pub(crate) fn resolve_target_from(
    _paths: &Paths,
    target: &str,
    content: &std::path::Path,
    names: &InstallNames,
) -> Result<ResolvedTarget> {
    let (_path, file_name) = archive_identity(target)?;
    let sha =
        util::sha256_file(content).with_context(|| format!("hashing {}", content.display()))?;
    if is_bare_elf(&file_name, content) {
        return import_bare_elf(_paths, &file_name, content, &sha, names);
    }
    if names.any() {
        bail!(
            "--name and --version apply only to a bare ELF executable; {file_name} is an archive"
        );
    }
    let derived = derive::for_archive(content)?;
    if file_name.to_ascii_lowercase().ends_with(".deb") {
        let recipe = derived.recipe.clone();
        let recipe_path = std::path::PathBuf::from("<automatic>");
        return Ok((
            recipe.package.name.clone(),
            Some(derived),
            Some((recipe, recipe_path)),
        ));
    }
    let source_marker = derived.source_like.clone();
    if source_marker.is_some() {
        let imported = import_source_recipe(&derived, content, &file_name, &sha);
        derived.discard();
        let (recipe, recipe_path) = imported?;
        return Ok((
            recipe.package.name.clone(),
            None,
            Some((recipe, recipe_path)),
        ));
    }
    if !derived.prebuilt_like {
        derived.discard();
        bail!(
            "{file_name} has no supported build marker and does not look like a prebuilt package;\n  \
             include a supported top-level source marker (configure, Cargo.toml, meson.build, Makefile) \
             or keep prebuilt files below root directories such as usr, etc, or opt."
        );
    }
    let recipe = derived.recipe.clone();
    let name = recipe.package.name.clone();
    let recipe_path = std::path::PathBuf::from("<automatic>");
    Ok((name, Some(derived), Some((recipe, recipe_path))))
}

pub(crate) fn short_hash(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

#[cfg(test)]
mod tests;
