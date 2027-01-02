use anyhow::{bail, Context, Result};
use std::path::PathBuf;

use crate::{derive, recipe, util};

pub(super) fn basic_source_recipe(
    derived: &derive::Derived,
    file_name: &str,
    sha: &str,
) -> Result<String> {
    let (system, args) = match derived.source_like.as_deref() {
        Some("configure" | "configure.ac") => ("autotools", ""),
        Some("Cargo.toml") => ("cargo", ""),
        Some("meson.build") => ("meson", ""),
        Some("CMakeLists.txt") => ("cmake", ""),
        Some("setup.py") | Some("pyproject.toml") => ("python", ""),
        Some("go.mod") => ("go", ""),
        Some("Makefile") => ("custom", "build.args = make, make install\n"),
        Some("build.sh") => ("custom", "build.args = sh build.sh\n"),
        Some("BUILD.gn" | ".gn" | "DEPS") => ("gn", ""),
        _ => ("custom", ""),
    };
    let prefix = if system == "gn" {
        format!("/usr/lib/{}", derived.recipe.package.name)
    } else {
        "/usr".to_string()
    };
    let marker = derived.source_like.as_deref().unwrap_or("source tree");
    Ok(format!(
        "# Generated automatically by moirse install from {file_name} ({marker}).\n\
         # source.sha256 is the initial pin; later installs verify this archive.\n\
         package.name = {name}\n\
         package.version = {version}\n\
         source.kind = source\n\
         source.file = {file_name}\n\
         source.sha256 = {sha}\n\
         build.system = {system}\n\
         {args}install.prefix = {prefix}\n",
        name = derived.recipe.package.name,
        version = derived.recipe.package.version,
    ))
}

pub(super) fn parse_generated_recipe(
    text: &str,
    file_name: &str,
) -> Result<(recipe::Recipe, PathBuf)> {
    let recipe = recipe::Recipe::parse(text)
        .with_context(|| format!("generated recipe for {file_name} is invalid"))?;
    recipe
        .validate()
        .with_context(|| format!("generated recipe for {file_name} is invalid"))?;
    Ok((recipe, PathBuf::from("<automatic>")))
}

pub(super) fn import_source_recipe(
    derived: &derive::Derived,
    archive: &std::path::Path,
    file_name: &str,
    sha: &str,
) -> Result<(recipe::Recipe, PathBuf)> {
    let text = basic_source_recipe(derived, file_name, sha)?;
    if util::sha256_file(archive)? != sha {
        bail!("source archive changed while it was being imported; run the install again");
    }
    parse_generated_recipe(&text, file_name)
}
