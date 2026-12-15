use anyhow::{bail, Context, Result};
use std::io::Write;
use std::path::PathBuf;

use crate::paths::Paths;
use crate::{derive, paths, recipe, util};

fn basic_source_recipe(derived: &derive::Derived, file_name: &str, sha: &str) -> Result<String> {
    let (system, args) = match derived.source_like.as_deref() {
        Some("configure" | "configure.ac") => ("autotools", ""),
        Some("Cargo.toml") => ("cargo", ""),
        Some("meson.build") => ("meson", ""),
        Some("Makefile") => ("custom", "build.args = make, make install\n"),
        _ => ("custom", ""),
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
         {args}install.prefix = /usr\n",
        name = derived.recipe.package.name,
        version = derived.recipe.package.version,
    ))
}

/// Saves a generated declaration without replacing one another import wrote.
pub(super) fn persist_generated_recipe(
    paths: &Paths,
    text: &str,
    file_name: &str,
    sha: &str,
    source_kind: &str,
) -> Result<(recipe::Recipe, PathBuf, Option<tempfile::TempDir>)> {
    let recipe = recipe::Recipe::parse(text)
        .with_context(|| format!("generated recipe for {file_name} is invalid"))?;
    recipe
        .validate()
        .with_context(|| format!("generated recipe for {file_name} is invalid"))?;

    if crate::cli::install_flags().dry_run {
        let directory = tempfile::tempdir().context("creating a temporary recipe directory")?;
        let path = directory.path().join(format!(
            "{}.{}",
            recipe.package.name,
            paths::RECIPE_EXTENSION
        ));
        let mut temporary = crate::util::create_private(&path)?;
        temporary
            .write_all(text.as_bytes())
            .with_context(|| format!("writing {}", path.display()))?;
        temporary
            .sync_all()
            .with_context(|| format!("syncing {}", path.display()))?;
        return Ok((recipe, path, Some(directory)));
    }

    let recipes = paths.recipes();
    std::fs::create_dir_all(&recipes).with_context(|| format!("creating {}", recipes.display()))?;
    let path = paths.recipe_file(&recipe.package.name);
    let mut temporary = tempfile::Builder::new()
        .prefix(".import-")
        .suffix(".port")
        .tempfile_in(&recipes)
        .with_context(|| format!("creating a recipe in {}", recipes.display()))?;
    temporary
        .write_all(text.as_bytes())
        .with_context(|| format!("writing {}", temporary.path().display()))?;
    temporary
        .as_file()
        .sync_all()
        .with_context(|| format!("syncing {}", temporary.path().display()))?;

    match temporary.persist_noclobber(&path) {
        Ok(_) => Ok((recipe, path, None)),
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = recipe::Recipe::load(&path)
                .with_context(|| format!("reading existing recipe {}", path.display()))?;
            if existing.source.kind == source_kind
                && existing.source.file == file_name
                && existing.source.sha256 == sha
            {
                Ok((existing, path, None))
            } else {
                bail!(
                    "no recipe matched {file_name}, and {} already exists with a different source; \
                     refusing to overwrite it",
                    path.display()
                )
            }
        }
        Err(error) => Err(anyhow::anyhow!(
            "writing {}: {}",
            path.display(),
            error.error
        )),
    }
}

pub(super) fn import_source_recipe(
    paths: &Paths,
    derived: &derive::Derived,
    archive: &std::path::Path,
    file_name: &str,
    sha: &str,
) -> Result<(recipe::Recipe, PathBuf, Option<tempfile::TempDir>)> {
    let text = basic_source_recipe(derived, file_name, sha)?;
    if util::sha256_file(archive)? != sha {
        bail!("source archive changed while it was being imported; run the install again");
    }
    persist_generated_recipe(paths, &text, file_name, sha, "source")
}

pub(super) fn import_prebuilt_recipe(
    paths: &Paths,
    derived: &derive::Derived,
    file_name: &str,
    archive_sha: &str,
) -> Result<(recipe::Recipe, PathBuf, Option<tempfile::TempDir>)> {
    let text = derive::prebuilt_recipe_text(derived, file_name, archive_sha);
    persist_generated_recipe(paths, &text, file_name, archive_sha, "binary")
}

pub(crate) fn backup_recipe(path: &std::path::Path) -> Result<()> {
    let backup = path.with_extension(format!(
        "{}.bak-{}",
        paths::RECIPE_EXTENSION,
        crate::clock::compact()
    ));
    let metadata =
        std::fs::symlink_metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!("recipe is not a regular file: {}", path.display());
    }
    let mut input =
        std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut output = crate::util::create_private(&backup)?;
    std::io::copy(&mut input, &mut output)?;
    output.sync_all()?;
    say!("recipe   backup {}", backup.display());
    Ok(())
}

pub(crate) fn update_recipe_source(
    path: &std::path::Path,
    version: Option<&str>,
    file: &str,
    sha: &str,
) -> Result<()> {
    let text = String::from_utf8(crate::util::read_regular_nofollow(path)?)
        .with_context(|| format!("{} is not UTF-8", path.display()))?;
    if file.chars().any(char::is_control) || file.contains('#') {
        anyhow::bail!("the source file name cannot be written into a recipe: {file:?}");
    }
    let mut out = String::new();
    let mut block: Option<String> = None;
    for line in text.lines() {
        if let Some(marker) = block.as_deref() {
            out.push_str(line);
            out.push('\n');
            if line.trim_end() == marker {
                block = None;
            }
            continue;
        }
        let parsed = line.split_once('=');
        let key = parsed
            .as_ref()
            .map(|(key, _)| key.trim())
            .unwrap_or_default();
        let raw = parsed
            .as_ref()
            .map(|(_, raw)| raw.trim())
            .unwrap_or_default();
        if let Some(marker) = raw.strip_prefix("<<") {
            block = Some(marker.trim().to_string());
            out.push_str(line);
            out.push('\n');
            continue;
        }
        match key {
            "package.version" if version.is_some() => {
                out.push_str(&format!(
                    "package.version = {}\n",
                    version.unwrap_or_default()
                ));
            }
            "source.file" => out.push_str(&format!("source.file = {file}\n")),
            "source.sha256" => out.push_str(&format!("source.sha256 = {sha}\n")),
            _ => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    if block.is_some() {
        anyhow::bail!("the recipe has an unterminated block");
    }
    let parsed = recipe::Recipe::parse(&out)
        .map_err(|error| anyhow::anyhow!("updated recipe is invalid: {error:#}"))?;
    parsed.validate()?;
    let tmp = path.with_extension(format!("{}.new", paths::RECIPE_EXTENSION));
    let mut file = crate::util::create_private(&tmp)?;
    file.write_all(out.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub(crate) fn load_recipe(paths: &Paths, name: &str) -> Result<(recipe::Recipe, PathBuf)> {
    let path = paths.recipe_file(name);
    if !path.exists() {
        return Err(crate::error::Coded::new(
            crate::error::Code::InputMissing,
            format!(
                "recipe not found: {} (looked in {})",
                path.display(),
                paths.recipes().display()
            ),
        )
        .into());
    }
    let recipe = recipe::Recipe::load(&path).map_err(|error| {
        crate::error::Coded::new(crate::error::Code::RecipeInvalid, format!("{error:#}"))
    })?;
    Ok((recipe, path))
}
