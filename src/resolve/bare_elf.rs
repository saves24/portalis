use anyhow::Result;

use super::recipes::persist_generated_recipe;
use super::ResolvedTarget;
use crate::cli::InstallNames;
use crate::paths::Paths;
use crate::{derive, util};

pub(super) fn is_bare_elf(file_name: &str, content: &std::path::Path) -> bool {
    !derive::has_archive_suffix(file_name) && crate::elf::is_elf(content)
}

pub(super) fn bare_elf_version(file_name: &str) -> Option<String> {
    derive::raw_binary_identity(file_name).and_then(|(_, version)| version)
}

/// Imports a bare ELF executable with the same recipe fields a prebuilt package
/// carries. The file name is its path inside the stage.
pub(super) fn import_bare_elf(
    paths: &Paths,
    file_name: &str,
    content: &std::path::Path,
    sha: &str,
    names: &InstallNames,
) -> Result<ResolvedTarget> {
    crate::elf::runnable_elf(content)?
        .ok_or_else(|| anyhow::anyhow!("{} is not an ELF file", content.display()))?;
    let identity = derive::raw_binary_identity(file_name);
    let name = match &names.name {
        Some(name) => name.clone(),
        None => identity
            .as_ref()
            .map(|(name, _)| name.clone())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "cannot read a package name from {file_name}; rename it or pass --name"
                )
            })?,
    };
    let version = match &names.version {
        Some(version) => version.clone(),
        None => match bare_elf_version(file_name) {
            Some(version) => version,
            None => {
                util::warn(format_args!(
                    "the version of {file_name} is unknown; using 0"
                ));
                "0".to_string()
            }
        },
    };
    let text = derive::raw_elf_recipe_text(&name, &version, file_name, sha)?;
    let (recipe, recipe_path, temporary) =
        persist_generated_recipe(paths, &text, file_name, sha, "binary")?;
    Ok((
        recipe.package.name.clone(),
        None,
        None,
        Some((recipe, recipe_path)),
        temporary,
    ))
}
