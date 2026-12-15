//! Turning what the caller asked for into the recipe and paths an install uses.
use crate::cli::InstallNames;
use crate::paths::Paths;
use crate::recipe;
use crate::{derive, util};

use anyhow::{bail, Context, Result};

mod archive;
mod bare_elf;
mod config;
mod dependencies;
mod recipes;
mod versions;

pub(crate) use archive::sidecar_recipe_for;
pub(crate) use config::require_signature;
pub(crate) use dependencies::{dependency_graph, find_cycle};
pub(crate) use recipes::{backup_recipe, load_recipe, update_recipe_source};
pub(crate) use versions::{compare_versions, ARCH_SEGMENTS};
#[cfg(test)]
pub(crate) use versions::version_from_file;

use archive::{archive_identity, archive_version, scan_recipes, select_recipe, sidecar_recipe};
use bare_elf::{bare_elf_version, import_bare_elf, is_bare_elf};
use recipes::{import_prebuilt_recipe, import_source_recipe};


pub(crate) struct PendingRecipe {
    pub(crate) path: std::path::PathBuf,
    pub(crate) version: Option<String>,
    pub(crate) file: String,
    pub(crate) sha: String,
    /// A bare ELF brings its own new binary; its pin follows the file.
    pub(crate) follow_source: bool,
}

type SidecarRecipe = (recipe::Recipe, std::path::PathBuf);
type ResolvedTarget = (
    String,
    Option<derive::Derived>,
    Option<PendingRecipe>,
    Option<SidecarRecipe>,
    Option<tempfile::TempDir>,
);

pub(crate) fn resolve_target(
    paths: &Paths,
    target: &str,
    keep_privileged: bool,
) -> Result<ResolvedTarget> {
    resolve_target_from(
        paths,
        target,
        std::path::Path::new(target),
        keep_privileged,
        &InstallNames::default(),
    )
}

/// Resolves a recipe from the caller's directory but reads package content from
/// a stable private copy. The copy is what the caller must keep until install
/// finishes.
pub(crate) fn resolve_target_from(
    paths: &Paths,
    target: &str,
    content: &std::path::Path,
    keep_privileged: bool,
    names: &InstallNames,
) -> Result<ResolvedTarget> {
    let (path, file_name) = archive_identity(target)?;
    let sha =
        util::sha256_file(content).with_context(|| format!("hashing {}", content.display()))?;
    if let Some((name, recipe_path)) = sidecar_recipe(&path)? {
        let bare_elf = is_bare_elf(&file_name, content);
        if names.name.is_some() {
            bail!(
                "{} already names this package; --name applies only when importing a bare ELF",
                recipe_path.display()
            );
        }
        if names.any() && !bare_elf {
            bail!(
                "{} already declares this package; --name and --version apply only to a bare ELF",
                recipe_path.display()
            );
        }
        let recipe = recipe::Recipe::load(&recipe_path)?;
        let pending = (recipe.source.sha256 != sha).then(|| PendingRecipe {
            path: recipe_path.clone(),
            version: names
                .version
                .clone()
                .or_else(|| bare_elf.then(|| bare_elf_version(&file_name)).flatten())
                .or_else(|| archive_version(&file_name, &name)),
            file: file_name.clone(),
            sha: sha.clone(),
            follow_source: bare_elf,
        });
        // A `.deb` is an ar container around the actual payload. Keep the
        // existing declaration, but derive the payload stream here so every
        // DEB path uses one consistent unpack source.
        let derived = file_name
            .to_ascii_lowercase()
            .ends_with(".deb")
            .then(|| derive::for_archive(content, true))
            .transpose()?;
        let recipe_sidecar = Some((recipe, recipe_path));
        return Ok((name, derived, pending, recipe_sidecar, None));
    }
    let (exact, matching, broken) = scan_recipes(paths, &file_name)?;
    let Some((name, recipe_path)) =
        select_recipe(paths, &file_name, &path, exact, matching, &broken)?
    else {
        if is_bare_elf(&file_name, content) {
            return import_bare_elf(paths, &file_name, content, &sha, names);
        }
        if names.any() {
            bail!(
                "--name and --version apply only to a bare ELF executable; {file_name} is an archive"
            );
        }
        // A source archive can establish its own initial pin. Debian packages
        // are a self-describing prebuilt format; a tar without source markers
        // is imported as a prebuilt package so a downloaded archive remains
        // manageable instead of requiring a hand-written sidecar.
        let derived = derive::for_archive(content, keep_privileged)?;
        if file_name.to_ascii_lowercase().ends_with(".deb") {
            let (recipe, recipe_path, temporary) =
                import_prebuilt_recipe(paths, &derived, &file_name, &sha)?;
            return Ok((
                recipe.package.name.clone(),
                Some(derived),
                None,
                Some((recipe, recipe_path)),
                temporary,
            ));
        }
        let source_marker = derived.source_like.clone();
        if source_marker.is_some() {
            let imported = import_source_recipe(paths, &derived, content, &file_name, &sha);
            derived.discard();
            let (recipe, recipe_path, temporary) = imported?;
            return Ok((
                recipe.package.name.clone(),
                None,
                None,
                Some((recipe, recipe_path)),
                temporary,
            ));
        }
        if !derived.prebuilt_like {
            derived.discard();
            bail!(
                "{file_name} has no supported build marker and does not look like a prebuilt package;\n  \
                 add a .port recipe with explicit build steps, or include a top-level source marker\n  \
                 (configure, Cargo.toml, meson.build, Makefile).\n  \
                 A prebuilt archive must keep its files below root directories such as usr, etc, or opt."
            );
        }
        let imported = import_prebuilt_recipe(paths, &derived, &file_name, &sha);
        let name = derived.recipe.package.name.clone();
        let (recipe, recipe_path, temporary) = imported?;
        return Ok((
            name,
            Some(derived),
            None,
            Some((recipe, recipe_path)),
            temporary,
        ));
    };
    let recipe = recipe::Recipe::load(&recipe_path)?;
    let bare_elf = is_bare_elf(&file_name, content);
    if names.name.is_some() {
        bail!(
            "{} already names this package; --name applies only when importing a bare ELF",
            recipe_path.display()
        );
    }
    if names.any() && !bare_elf {
        bail!(
            "{} already declares this package; --name and --version apply only to a bare ELF",
            recipe_path.display()
        );
    }
    let pending = (recipe.source.sha256 != sha).then(|| PendingRecipe {
        path: recipe_path.clone(),
        version: names
            .version
            .clone()
            .or_else(|| bare_elf.then(|| bare_elf_version(&file_name)).flatten())
            .or_else(|| archive_version(&file_name, &name)),
        file: file_name.clone(),
        sha: sha.clone(),
        follow_source: bare_elf,
    });
    let derived = file_name
        .to_ascii_lowercase()
        .ends_with(".deb")
        .then(|| derive::for_archive(content, true))
        .transpose()?;
    let recipe_sidecar = Some((recipe, recipe_path));
    Ok((name, derived, pending, recipe_sidecar, None))
}


pub(crate) fn short_hash(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::archive::archive_version;
    use super::recipes::persist_generated_recipe;
    use std::sync::{Arc, Barrier};
    use std::thread;

    fn generated_text(sha: &str) -> String {
        format!(
            "package.name = auto\n\
             package.version = 1.0\n\
             source.kind = source\n\
             source.file = auto-1.0.tar\n\
             source.sha256 = {sha}\n\
             build.system = custom\n\
             install.prefix = /usr\n"
        )
    }

    #[test]
    fn deb_versions_are_parsed_for_pending_pins() {
        assert_eq!(
            archive_version("debup_2.0_amd64.deb", "debup"),
            Some("2.0".into())
        );
        assert_eq!(
            archive_version("debup-2.0.deb", "debup"),
            Some("2.0".into())
        );
    }

    #[test]
    fn numeric_prereleases_sort_before_the_release() {
        use std::cmp::Ordering;
        assert_eq!(compare_versions("1.0-rc1", "1.0"), Some(Ordering::Less));
        assert_eq!(compare_versions("1.0-1", "1.0"), Some(Ordering::Greater));
        assert_eq!(
            compare_versions("1.0+deb12u1", "1.0"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_versions("1.0.1", "1.0"), Some(Ordering::Greater));
    }

    #[test]
    fn concurrent_generated_recipes_do_not_replace_each_other() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(dir.path());
        std::fs::create_dir_all(paths.recipes()).expect("recipes");
        let sha = "a".repeat(64);
        let text = generated_text(&sha);
        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let paths = paths.clone();
            let text = text.clone();
            let sha = sha.clone();
            let barrier = barrier.clone();
            handles.push(thread::spawn(move || {
                barrier.wait();
                persist_generated_recipe(&paths, &text, "auto-1.0.tar", &sha, "source")
                    .map(|(recipe, path, _)| (recipe.package.name, path))
            }));
        }

        for handle in handles {
            let (name, path) = handle.join().expect("thread").expect("generated recipe");
            assert_eq!(name, "auto");
            assert_eq!(path, paths.recipe_file("auto"));
        }

        let path = paths.recipe_file("auto");
        let recipe = recipe::Recipe::load(&path).expect("load generated recipe");
        assert_eq!(recipe.source.sha256, sha);
        let leftovers = std::fs::read_dir(paths.recipes())
            .expect("recipes")
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(".import-"))
            .count();
        assert_eq!(leftovers, 0, "a concurrent import left a temporary recipe");
    }

    #[test]
    fn a_generated_recipe_does_not_replace_a_different_existing_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(dir.path());
        std::fs::create_dir_all(paths.recipes()).expect("recipes");
        let old_sha = "b".repeat(64);
        let old_text = generated_text(&old_sha);
        persist_generated_recipe(&paths, &old_text, "auto-1.0.tar", &old_sha, "source")
            .expect("initial recipe");

        let new_sha = "c".repeat(64);
        let error = persist_generated_recipe(
            &paths,
            &generated_text(&new_sha),
            "auto-1.0.tar",
            &new_sha,
            "source",
        )
        .expect_err("a different existing recipe was replaced");
        assert!(
            format!("{error:#}").contains("refusing to overwrite"),
            "unexpected error: {error:#}"
        );
        let saved = recipe::Recipe::load(&paths.recipe_file("auto")).expect("load recipe");
        assert_eq!(saved.source.sha256, old_sha);
    }
}
