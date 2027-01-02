use anyhow::{Context, Result};
use std::path::Path;

use super::super::naming::{leaf, one_line};
use crate::recipe::Recipe;

/// Builds the origin line for an imported package.
pub(super) fn origin_text(
    archive: &Path,
    file_name: &str,
    payload: &Path,
    sha: &str,
    temporary: bool,
) -> Result<String> {
    if !temporary {
        return Ok(format!("imported from {file_name}"));
    }
    let archive_sha = crate::util::sha256_file(archive)
        .with_context(|| format!("hashing {}", archive.display()))?;
    Ok(format!(
        "imported from {file_name} (archive {}, payload {}, payload {})",
        &archive_sha[..12],
        leaf(payload),
        &sha[..12]
    ))
}

pub(super) fn record_privileged(file_name: &str, setuid: &[String], setgid: &[String]) {
    if setuid.is_empty() && setgid.is_empty() {
        return;
    }
    let mut listed: Vec<String> = setuid.iter().chain(setgid.iter()).cloned().collect();
    listed.sort();
    listed.dedup();
    crate::util::note(&format!(
        "note: {file_name} carries privileged files ({}); recording them in the build configuration",
        listed.join(", ")
    ));
}

/// Builds the recipe a prebuilt package needs: no build steps, rooted at `/`.
pub(super) fn derived_recipe(
    name: &str,
    version: &str,
    origin: &str,
    file_name: &str,
    sha: &str,
    setuid: &[String],
    setgid: &[String],
) -> Result<Recipe> {
    one_line("the package origin", origin)?;
    let mut text = format!(
        "package.name = {name}\n\
         package.version = {version}\n\
         package.description = {origin}\n\
         source.kind = binary\n\
         source.file = {file_name}\n\
         source.sha256 = {sha}\n\
         build.system = custom\n\
         install.prefix = /\n"
    );
    if !setuid.is_empty() {
        text.push_str(&format!("install.setuid = {}\n", setuid.join(", ")));
    }
    if !setgid.is_empty() {
        text.push_str(&format!("install.setgid = {}\n", setgid.join(", ")));
    }
    if !setuid.is_empty() || !setgid.is_empty() {
        one_line("the package name", name)?;
    }
    let recipe =
        Recipe::parse(&text).with_context(|| format!("building a recipe for {file_name}"))?;
    recipe.validate()?;
    Ok(recipe)
}

/// The recipe a bare ELF executable needs. Its path inside the stage is the
/// file name, the same layout a prebuilt archive keeps for a payload file.
pub(crate) fn raw_elf_recipe_text(
    name: &str,
    version: &str,
    file_name: &str,
    sha256: &str,
) -> Result<String> {
    one_line("the package name", name)?;
    one_line("the package version", version)?;
    one_line("the file name", file_name)?;
    Ok(format!(
        "package.name = {name}\n\
         package.version = {version}\n\
         source.kind = binary\n\
         source.file = {file_name}\n\
         source.sha256 = {sha256}\n\
         build.system = custom\n\
         install.prefix = /\n"
    ))
}
