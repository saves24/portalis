//! Turning what the caller asked for into the recipe and paths an install uses.
use crate::cli::InstallNames;
use crate::db;
use crate::paths::Paths;
use crate::recipe;
use crate::{derive, paths, util};
use anyhow::{bail, Context, Result};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

fn trusted_sidecar(path: &std::path::Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(path) else {
        return false;
    };
    metadata.file_type().is_file() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
}

/// A recipe whose source fields no longer match the archive. It is rewritten
/// only after the install has gone through.
pub(crate) struct PendingRecipe {
    pub(crate) path: std::path::PathBuf,
    pub(crate) version: Option<String>,
    pub(crate) file: String,
    pub(crate) sha: String,
    /// A bare ELF brings its own new binary; its pin follows the file.
    pub(crate) follow_source: bool,
}

/// The basic declaration written when a source archive arrives without one.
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
fn persist_generated_recipe(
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

fn import_source_recipe(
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

fn import_prebuilt_recipe(
    paths: &Paths,
    derived: &derive::Derived,
    file_name: &str,
    archive_sha: &str,
) -> Result<(recipe::Recipe, PathBuf, Option<tempfile::TempDir>)> {
    let text = derive::prebuilt_recipe_text(derived, file_name, archive_sha);
    persist_generated_recipe(paths, &text, file_name, archive_sha, "binary")
}

fn archive_identity(target: &str) -> Result<(std::path::PathBuf, String)> {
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
type ResolvedTarget = (
    String,
    Option<derive::Derived>,
    Option<PendingRecipe>,
    Option<SidecarRecipe>,
    Option<tempfile::TempDir>,
);

fn sidecar_recipe(archive: &std::path::Path) -> Result<Option<(String, PathBuf)>> {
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

fn archive_version(file_name: &str, package: &str) -> Option<String> {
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

fn scan_recipes(paths: &Paths, file_name: &str) -> Result<RecipeScan> {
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

fn select_recipe(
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

fn is_bare_elf(file_name: &str, content: &std::path::Path) -> bool {
    !derive::has_archive_suffix(file_name) && crate::elf::is_elf(content)
}

fn bare_elf_version(file_name: &str) -> Option<String> {
    derive::raw_binary_identity(file_name).and_then(|(_, version)| version)
}

/// Imports a bare ELF executable with the same recipe fields a prebuilt package
/// carries. The file name is its path inside the stage.
fn import_bare_elf(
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

/// Architecture segments a package name may carry, including the host's own.
pub(crate) const ARCH_SEGMENTS: &[&str] = &[
    "x86_64",
    "i686",
    "i386",
    "aarch64",
    "armv7h",
    "armv6h",
    "riscv64",
    "loongarch64",
    "ppc64le",
    "s390x",
    "any",
    "noarch",
    std::env::consts::ARCH,
];

pub(crate) fn version_from_file(file_name: &str, package: &str) -> Option<String> {
    let mut stem = file_name;
    for suffix in [".tar.zst", ".tar.xz", ".tar.gz", ".tar.bz2", ".tgz", ".tar"] {
        if let Some(rest) = stem.strip_suffix(suffix) {
            stem = rest;
            break;
        }
    }
    let rest = stem.strip_prefix(&format!("{package}-"))?;
    // a trailing architecture segment is not part of the version
    let rest = match rest.rsplit_once('-') {
        Some((head, tail)) if ARCH_SEGMENTS.contains(&tail) => head,
        _ => rest,
    };
    if rest.is_empty()
        || !rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
    {
        return None;
    }
    Some(rest.to_string())
}

/// Compare version strings without treating arbitrary non-numeric parts as an
/// error. Returns `None` when neither value can be ordered reliably.
pub(crate) fn compare_versions(left: &str, right: &str) -> Option<std::cmp::Ordering> {
    let left_raw = left;
    let right_raw = right;
    fn tokens(value: &str) -> Vec<&str> {
        value
            .split(|character: char| !character.is_ascii_alphanumeric())
            .filter(|part| !part.is_empty())
            .collect()
    }
    fn order(left: &str, right: &str) -> std::cmp::Ordering {
        match (left.parse::<u64>(), right.parse::<u64>()) {
            (Ok(left), Ok(right)) => left.cmp(&right),
            _ => left.to_ascii_lowercase().cmp(&right.to_ascii_lowercase()),
        }
    }
    let left = tokens(left);
    let right = tokens(right);
    if left.is_empty() || right.is_empty() {
        return None;
    }
    for (left, right) in left.iter().zip(&right) {
        let ordering = order(left, right);
        if ordering != std::cmp::Ordering::Equal {
            return Some(ordering);
        }
    }
    if left.len() == right.len() {
        return Some(std::cmp::Ordering::Equal);
    }
    // A numeric suffix such as 1.0.1 is newer than 1.0. A Debian revision
    // (1.0-1) or stable rebuild (1.0+deb12u1) is also an update, while an
    // alphabetic prerelease such as 1.0-rc1 stays older than 1.0.
    let (longer, left_is_longer) = if left.len() > right.len() {
        (left[right.len()], true)
    } else {
        (right[left.len()], false)
    };
    let longer_raw = if left_is_longer { left_raw } else { right_raw };
    let pre_release = longer
        .chars()
        .any(|character| character.is_ascii_alphabetic())
        && !longer_raw.contains('+');
    let ordering = if pre_release {
        std::cmp::Ordering::Less
    } else {
        std::cmp::Ordering::Greater
    };
    Some(if left_is_longer {
        ordering
    } else {
        ordering.reverse()
    })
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

pub(crate) fn config_bool(paths: &Paths, section: &str, key: &str) -> Result<bool> {
    let conf = util::load_conf(&paths.config_file())?;
    conf.flag(&format!("{section}.{key}"), false)
}

/// True when a Portalis manifest must verify with a trusted local key.
///
/// This is local manifest trust; it does not validate an upstream package
/// signature. Prebuilt archives are refused only when this setting is
/// explicitly enabled; otherwise they follow their format-specific checks and
/// warnings.
pub(crate) fn require_signature(paths: &Paths) -> Result<bool> {
    config_bool(paths, "security", "require_signature")
}

/// Declared dependencies plus the recipes that could not be read.
pub(crate) struct DependencyGraph {
    pub(crate) edges: std::collections::BTreeMap<String, Vec<String>>,
    pub(crate) unreadable: Vec<String>,
}

pub(crate) fn dependency_graph(paths: &Paths, db: &db::Db) -> Result<DependencyGraph> {
    let mut graph = std::collections::BTreeMap::new();
    let mut unreadable = Vec::new();
    match std::fs::read_dir(paths.recipes()) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.with_context(|| {
                    format!("reading an entry of {}", paths.recipes().display())
                })?;
                if !paths::is_recipe(&entry.path()) {
                    continue;
                }
                match recipe::Recipe::load(&entry.path()) {
                    Ok(recipe) => {
                        graph.insert(recipe.package.name.clone(), recipe.package.depends.clone());
                    }
                    Err(_) => unreadable.push(entry.file_name().to_string_lossy().into_owned()),
                }
            }
        }
        // a fresh system has no recipe directory yet, and an import does not need one
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", paths.recipes().display()));
        }
    }
    for pkg in db.packages()? {
        if !graph.contains_key(&pkg.name) {
            graph.insert(pkg.name.clone(), db.depends_of(&pkg.name)?);
        }
    }
    Ok(DependencyGraph {
        edges: graph,
        unreadable,
    })
}

pub(crate) fn find_cycle(
    graph: &std::collections::BTreeMap<String, Vec<String>>,
    start: &str,
) -> Option<Vec<String>> {
    fn walk(
        graph: &std::collections::BTreeMap<String, Vec<String>>,
        node: &str,
        stack: &mut Vec<String>,
        seen: &mut std::collections::HashSet<String>,
    ) -> Option<Vec<String>> {
        stack.push(node.to_string());
        for dep in graph.get(node).cloned().unwrap_or_default() {
            if let Some(position) = stack.iter().position(|entry| entry == &dep) {
                let mut cycle = stack[position..].to_vec();
                cycle.push(dep);
                return Some(cycle);
            }
            if seen.contains(&dep) {
                continue;
            }
            if let Some(found) = walk(graph, &dep, stack, seen) {
                return Some(found);
            }
        }
        stack.pop();
        seen.insert(node.to_string());
        None
    }
    walk(
        graph,
        start,
        &mut Vec::new(),
        &mut std::collections::HashSet::new(),
    )
}

pub(crate) fn short_hash(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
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

#[cfg(test)]
mod tests {
    use super::*;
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
