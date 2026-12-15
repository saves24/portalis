//! The install command: resolving the target, building it and applying it.

use crate::build;
use crate::check;
use crate::cli::{install_flags, InstallFlags, InstallNames};
use crate::commands::{housekeeping, report_reclaimable_stores, store_in_use};
use crate::db;
use crate::elf;
use crate::install;
use crate::json;
use crate::paths::Paths;
use crate::policy;
use crate::resolve::{
    backup_recipe, dependency_graph, find_cycle, load_recipe, require_signature, resolve_target,
    short_hash, update_recipe_source, PendingRecipe,
};
use crate::sign;
use crate::util;
use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;

mod container;
mod remove;
mod report;

pub(crate) use container::{
    install_container_archive, install_container_archives, install_source_container,
    is_container_archive, upgrade_container_archive, upgrade_container_archives,
    upgrade_source_container,
};
pub(crate) use remove::{container_remove, remove_dispatch, RemoveOptions};

struct ResolvedInstall {
    name: String,
    recipe: crate::recipe::Recipe,
    recipe_path: std::path::PathBuf,
    source_path: std::path::PathBuf,
    payload: TempPayload,
    local_flags: Option<build::LocalFlags>,
    pending_recipe: Option<PendingRecipe>,
    archive_sha256: String,
    recipe_temporary: Option<tempfile::TempDir>,
    archive_copy: Option<crate::distro::PackageCopy>,
}

fn apply_pending_pin(
    recipe: &mut crate::recipe::Recipe,
    pending: &PendingRecipe,
    update_pin: bool,
) -> Result<()> {
    if recipe.source.sha256 != pending.sha && !update_pin && !pending.follow_source {
        let version_note = match &pending.version {
            Some(version) if *version != recipe.package.version => format!(
                "\n  the recipe pins version {}, this archive is {}",
                recipe.package.version, version
            ),
            _ => String::new(),
        };
        return Err(crate::error::Coded::new(
            crate::error::Code::ShaMismatch,
            format!(
                "the archive does not match the hash pinned in {}\n  pinned {}\n  actual   {}{}\n\
                 run the install again with PORTALIS_UPDATE_PIN=1 to pin this archive instead",
                pending.path.display(),
                recipe.source.sha256,
                pending.sha,
                version_note
            ),
        )
        .into());
    }
    if let Some(version) = &pending.version {
        recipe.package.version = version.clone();
    }
    recipe.source.file = pending.file.clone();
    recipe.source.sha256 = pending.sha.clone();
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostMode {
    Install,
    Upgrade,
    Container,
}

fn resolve_install(
    paths: &Paths,
    db: &db::Db,
    target: &str,
    flags: &InstallFlags,
    mode: HostMode,
    names: &InstallNames,
) -> Result<ResolvedInstall> {
    let archive_input = std::path::Path::new(target);
    let (archive_sha256, archive_copy) = if archive_input.is_file() {
        let file_name = archive_input
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("{} has no file name", archive_input.display()))?
            .to_string_lossy()
            .to_string();
        let copy = crate::distro::copy_package(archive_input, &file_name, true)?;
        let digest = crate::integrity::inspect_named(copy.archive.as_path(), archive_input)?;
        (Some(digest), Some(copy))
    } else {
        (None, None)
    };
    let content = archive_copy
        .as_ref()
        .map(|copy| copy.archive.as_path())
        .unwrap_or(archive_input);
    let (name, derived, pending_recipe, sidecar, recipe_temporary) = if archive_copy.is_some() {
        crate::resolve::resolve_target_from(paths, target, content, flags.keep_privileged, names)?
    } else {
        resolve_target(paths, target, flags.keep_privileged)?
    };
    let candidate_version = derived
        .as_ref()
        .map(|derived| derived.recipe.package.version.clone())
        .or_else(|| {
            pending_recipe
                .as_ref()
                .and_then(|pending| pending.version.clone())
        })
        .or_else(|| {
            sidecar
                .as_ref()
                .map(|(recipe, _)| recipe.package.version.clone())
        })
        .unwrap_or_default();
    let installed = db.package(&name)?;
    match mode {
        HostMode::Install => {
            // Existing install semantics are intentionally preserved: a user
            // may update or reinstall an installed package through install.
            if let Some(existing) = &installed {
                if crate::resolve::compare_versions(&candidate_version, &existing.version)
                    == Some(std::cmp::Ordering::Less)
                {
                    crate::util::warn(format_args!(
                        "{} {} is older than the installed {}; install will downgrade it",
                        name, candidate_version, existing.version
                    ));
                }
            }
        }
        HostMode::Upgrade => {
            let Some(existing) = &installed else {
                bail!("{name} is not installed; use `moirse install {target}` to install it");
            };
            if candidate_version.is_empty() {
                bail!(
                    "cannot determine the version of {target}; refusing to upgrade {}",
                    existing.name
                );
            }
            match crate::resolve::compare_versions(&candidate_version, &existing.version) {
                Some(std::cmp::Ordering::Equal) => bail!(
                    "{} is already at version {}; {target} is not a new version",
                    existing.name,
                    existing.version
                ),
                Some(std::cmp::Ordering::Less) => bail!(
                    "{} {} would be a downgrade from {}; use `moirse rollback {} {}` instead",
                    existing.name,
                    candidate_version,
                    existing.version,
                    existing.name,
                    candidate_version
                ),
                _ => {}
            }
        }
        HostMode::Container => {}
    }
    let archive_path = std::fs::canonicalize(content)
        .with_context(|| format!("resolving {}", content.display()))?;
    let is_deb = archive_path.extension().and_then(|ext| ext.to_str()) == Some("deb");
    // the payload is already unpacked; register it before the checks below
    let mut payload = TempPayload::default();
    if let Some(derived) = &derived {
        payload.path = derived.temporary.then(|| derived.payload.clone());
        payload.work = Some(derived.work.clone());
        report::warn_deb_compatibility(derived, mode);
    }
    if derived.is_some() && flags.local {
        bail!("{name} is a prebuilt package; --local compiler flags do not apply");
    }
    let sidecar_deb = is_deb && sidecar.is_some();
    let payload_sha = derived
        .as_ref()
        .map(|derived| derived.recipe.source.sha256.clone());
    let (recipe, recipe_path, source_path) = match (derived, sidecar) {
        (Some(derived), Some((recipe, recipe_path))) if is_deb => {
            let path =
                std::fs::canonicalize(&derived.payload).unwrap_or_else(|_| derived.payload.clone());
            (recipe, recipe_path, path)
        }
        (Some(derived), _) => {
            let path =
                std::fs::canonicalize(&derived.payload).unwrap_or_else(|_| derived.payload.clone());
            (derived.recipe, archive_path.clone(), path)
        }
        (None, Some((recipe, recipe_path))) => (recipe, recipe_path, archive_path.clone()),
        (None, None) => {
            if flags.keep_privileged {
                eprintln!(
                    "note: PORTALIS_KEEP_PRIVILEGED applies to imported archives; {name} installs from a recipe, \
                     which declares its own install.setuid and install.setgid"
                );
            }
            let (recipe, path) = load_recipe(paths, &name)?;
            (recipe, path, archive_path.clone())
        }
    };
    let mut recipe = recipe;
    if let Some(pending) = &pending_recipe {
        apply_pending_pin(&mut recipe, pending, flags.update_pin)?;
    }
    if sidecar_deb {
        if let Some(payload_sha) = payload_sha {
            recipe.source.sha256 = payload_sha;
        }
    }
    let local_flags = if flags.local {
        match build::load_local_flags(paths, &name)? {
            Some(flags) => Some(flags),
            None => bail!(
                "{} requested --local but {} does not exist",
                name,
                build::local_config_path(paths, &name).display()
            ),
        }
    } else {
        None
    };
    Ok(ResolvedInstall {
        name,
        recipe,
        recipe_path,
        source_path,
        payload,
        local_flags,
        pending_recipe,
        archive_sha256: archive_sha256
            .map(|digest| digest.sha256)
            .unwrap_or_default(),
        recipe_temporary,
        archive_copy,
    })
}

fn dependency_stores(
    recipe: &crate::recipe::Recipe,
    paths: &Paths,
    db: &mut db::Db,
    dry_run: bool,
) -> Result<Vec<std::path::PathBuf>> {
    if !dry_run {
        housekeeping(paths, db);
        install::ensure_index(db, paths)?;
    }
    let graph = dependency_graph(paths, db)?;
    let unreadable: Vec<&str> = recipe
        .package
        .depends
        .iter()
        .map(|depend| depend.as_str())
        .filter(|depend| {
            graph
                .unreadable
                .iter()
                .any(|file| file.trim_end_matches(".port") == *depend)
        })
        .collect();
    if !unreadable.is_empty() {
        bail!(
            "cannot check {} for dependency cycles: the recipe for {} does not load",
            recipe.package.name,
            unreadable.join(", ")
        );
    }
    if let Some(cycle) = find_cycle(&graph.edges, &recipe.package.name) {
        bail!("dependency cycle: {}", cycle.join(" -> "));
    }
    let mut dep_stores = Vec::new();
    for dep in &recipe.package.depends {
        match db.package(dep)? {
            Some(row) => dep_stores.push(std::path::PathBuf::from(row.store_path)),
            None => match db
                .pending_packages()?
                .into_iter()
                .find(|pending| pending.name == *dep)
            {
                Some(row) => dep_stores.push(std::path::PathBuf::from(row.store_path)),
                None => bail!("missing build dependency: {dep}; install it first"),
            },
        }
    }
    Ok(dep_stores)
}

fn transitive_dependency_stores(
    recipe: &crate::recipe::Recipe,
    paths: &Paths,
    db: &db::Db,
) -> Result<Vec<std::path::PathBuf>> {
    let mut queue: std::collections::VecDeque<String> =
        recipe.package.depends.iter().cloned().collect();
    let mut seen = std::collections::BTreeSet::new();
    let mut stores = Vec::new();
    while let Some(name) = queue.pop_front() {
        if !seen.insert(name.clone()) {
            continue;
        }
        let row = match db.package(&name)? {
            Some(row) => row,
            None => match db
                .pending_packages()?
                .into_iter()
                .find(|pending| pending.name == name)
            {
                Some(row) => row,
                None => bail!("missing build dependency: {name}; install it first"),
            },
        };
        stores.push(std::path::PathBuf::from(row.store_path));
        let depends = match crate::recipe::Recipe::load(&paths.recipe_file(&name)) {
            Ok(recipe) => recipe.package.depends,
            Err(_) => db.depends_of(&name)?,
        };
        queue.extend(depends);
    }
    stores.sort();
    stores.dedup();
    Ok(stores)
}

fn sign_manifest(
    recipe: &crate::recipe::Recipe,
    outcome: &build::BuildOutcome,
    paths: &Paths,
    allow_unsigned: bool,
) -> Result<Option<String>> {
    let canonical = outcome.manifest.canonical_bytes()?;
    let signature = sign::sign_bytes(&canonical, paths)?;
    let trusted = sign::has_trusted_keys(&paths.trusted_keys())?;
    match signature.as_deref() {
        Some(sig) => {
            if !trusted {
                if allow_unsigned {
                    say!("signed   not stored: no trusted key accepts it");
                    return Ok(None);
                }
                return Err(crate::error::Coded::new(
                    crate::error::Code::SignatureRequired,
                    format!(
                        "the build was signed but no trusted key can verify it; add its public key to {} or set PORTALIS_ALLOW_UNSIGNED=1",
                        paths.trusted_keys().display()
                    ),
                )
                .into());
            }
            if !sign::verify_bytes(&canonical, sig, &paths.trusted_keys())? {
                return Err(crate::error::Coded::new(
                    crate::error::Code::SignatureRequired,
                    format!("signature verification failed for {}", recipe.package.name),
                )
                .into());
            }
            say!("signed   verified");
        }
        None => {
            if !trusted && !require_signature(paths)? {
                crate::util::warn(format_args!(
                    "{} {} is unsigned; trusted keys are not configured",
                    recipe.package.name, recipe.package.version
                ));
            }
            if trusted || require_signature(paths)? {
                if !allow_unsigned {
                    return Err(crate::error::Coded::new(
                        crate::error::Code::SignatureRequired,
                        "a signature is required but this build is unsigned \
                         (set PORTALIS_ALLOW_UNSIGNED=1 to override)",
                    )
                    .into());
                }
                say!("signed   unsigned build accepted by override");
            }
        }
    }
    Ok(signature)
}

fn finish_pending_recipe(pending: Option<&PendingRecipe>) {
    if let Some(pending) = pending {
        // the package is installed; a recipe that cannot be rewritten is a warning
        let written = backup_recipe(&pending.path).and_then(|_| {
            update_recipe_source(
                &pending.path,
                pending.version.as_deref(),
                &pending.file,
                &pending.sha,
            )
        });
        match written {
            Ok(()) => say!(
                "recipe   updated {} (version {}, file {}, sha {})",
                pending.path.display(),
                pending.version.as_deref().unwrap_or("unchanged"),
                pending.file,
                short_hash(&pending.sha)
            ),
            Err(error) => crate::util::warn(format_args!("the recipe was not updated: {error:#}")),
        }
    }
}

pub(crate) fn install_cmd(
    paths: &Paths,
    db: &mut db::Db,
    target: String,
    names: &InstallNames,
) -> Result<()> {
    install_cmd_mode(paths, db, target, names, HostMode::Install)
}

pub(crate) fn upgrade_cmd(
    paths: &Paths,
    db: &mut db::Db,
    target: String,
    names: &InstallNames,
) -> Result<()> {
    install_cmd_mode(paths, db, target, names, HostMode::Upgrade)
}

fn require_prebuilt_trust(
    paths: &Paths,
    recipe: Option<&crate::recipe::Recipe>,
    source_file: &str,
    subject: &str,
) -> Result<()> {
    if require_signature(paths)? {
        bail!(
            "refusing {subject}: security.require_signature is enabled; \
             prebuilt packages cannot be treated as unverified"
        );
    }
    let label = subject.strip_prefix("prebuilt ").unwrap_or(subject);
    let deb = source_file.to_ascii_lowercase().ends_with(".deb");
    if deb {
        crate::util::warn(format_args!(
            "installing prebuilt Debian {label}\n  the archive structure was checked; no publisher signature was verified"
        ));
        return Ok(());
    }
    // A prebuilt tar is still a valid user-installed package. Keep the
    // integrity and path checks, but do not turn `allow_unverified` into a
    // second installation gate: it only suppresses this warning.
    if !recipe.is_some_and(|recipe| recipe.package.allow_unverified) {
        crate::util::warn(format_args!(
            "installing prebuilt {label}\n  no publisher signature was verified"
        ));
    }
    Ok(())
}

fn install_cmd_mode(
    paths: &Paths,
    db: &mut db::Db,
    target: String,
    names: &InstallNames,
    mode: HostMode,
) -> Result<()> {
    // the command line only names the archive; every mode that changes what an
    // install accepts is set where the other internal switches live
    let flags = install_flags();
    let ResolvedInstall {
        name: _name,
        recipe,
        recipe_path,
        source_path,
        payload: _payload,
        local_flags,
        pending_recipe,
        archive_sha256,
        recipe_temporary: _recipe_temporary,
        archive_copy: _archive_copy,
    } = resolve_install(paths, db, &target, &flags, mode, names)?;
    if recipe.source.kind == "binary" {
        require_prebuilt_trust(
            paths,
            Some(&recipe),
            &recipe.source.file,
            &format!(
                "prebuilt package {} {}",
                recipe.package.name, recipe.package.version
            ),
        )?;
    }
    let _protected_scope =
        (recipe.source.kind == "binary").then(policy::allow_protected_for_prebuilt);
    let store_root_existed = paths.store().exists();
    let dep_stores = dependency_stores(&recipe, paths, db, flags.dry_run)?;
    let check_stores = transitive_dependency_stores(&recipe, paths, db)?;
    json::phase(
        if recipe.source.kind == "binary" {
            "unpack"
        } else {
            "build"
        },
        &recipe.package.name,
        &recipe.package.version,
    );
    // A prebuilt package is only unpacked.
    util::note(&match recipe.source.kind.as_str() {
        "binary" => format!(
            "unpacking {} {} (prebuilt package)",
            recipe.package.name, recipe.package.version
        ),
        _ => format!(
            "building {} {} with {} (the log is written while this runs)",
            recipe.package.name, recipe.package.version, recipe.build.system
        ),
    });
    let outcome = build::build(build::BuildRequest {
        recipe: &recipe,
        recipe_path: &recipe_path,
        paths,
        source_path: &source_path,
        archive_sha256: &archive_sha256,
        dep_stores: &dep_stores,
        local: local_flags.as_ref(),
        allow_path_leak: flags.allow_path_leak,
        db,
    })?;
    let profile = crate::software_profile::SoftwareProfile::from_manifest(
        &recipe.package.name,
        &recipe.package.version,
        &outcome.manifest,
        &outcome.store_path,
    )?;
    say!("profile  {}", profile.summary());
    if let Err(error) = db.record_software_profile(
        &recipe.package.name,
        &recipe.package.version,
        &profile,
        &format!("{:?}", profile.host_support),
        &format!("{:?}", profile.container_support),
    ) {
        crate::util::warn(format_args!("software profile was not recorded: {error:#}"));
    }
    let result = (|| -> Result<()> {
        policy::validate_at(&recipe, &outcome, &paths.target_root())?;
        check::run(&recipe, &outcome, paths, &check_stores)?;
        report::report_install_plan(&recipe, &recipe_path, &outcome, paths);
        if flags.dry_run {
            discard_unreferenced_store(db, paths, &outcome.store_path);
            let _ = std::fs::remove_file(&outcome.log_path);
            if !store_root_existed {
                let _ = std::fs::remove_dir(paths.store());
                if let Some(parent) = paths.store().parent() {
                    let _ = std::fs::remove_dir(parent);
                }
            }
            say!(
                "store    {} (built and discarded; nothing was applied)",
                outcome.store_path.display()
            );
            crate::verify::overlap_report(&recipe, &outcome, db, paths)?;
            json::done(serde_json::json!({
                "package": recipe.package.name,
                "version": recipe.package.version,
                "store": outcome.store_path.display().to_string(),
                "applied": false,
            }));
            return Ok(());
        }
        let signature = sign_manifest(&recipe, &outcome, paths, flags.allow_unsigned)?;
        if recipe.source.kind == "binary" {
            db.set_protected_scope(&recipe.package.name, true)?;
        }
        json::phase("activate", &recipe.package.name, &recipe.package.version);
        util::note(&format!(
            "applying {} {} ({} file(s))",
            recipe.package.name,
            recipe.package.version,
            outcome.manifest.files.len()
        ));
        install::install(
            &recipe,
            &outcome,
            db,
            paths,
            &install::InstallOptions { force: flags.force },
            signature.as_deref(),
        )?;
        for warning in crate::install::run_profile_hooks(&profile, &paths.target_root()) {
            crate::util::warn(format_args!("{warning}"));
        }
        if recipe.source.kind == "binary"
            && db
                .package(&recipe.package.name)?
                .is_some_and(|package| package.state == db::PackageState::Active)
        {
            db.set_protected_scope(&recipe.package.name, false)?;
        }
        if let Err(error) =
            db.in_transaction(|db| db.set_depends(&recipe.package.name, &recipe.package.depends))
        {
            crate::util::warn(format_args!("declared dependencies not recorded: {error}"));
        }
        report::report_activation(&recipe, &outcome, paths, db)?;
        finish_pending_recipe(pending_recipe.as_ref());
        Ok(())
    })();
    if result.is_err() {
        if recipe.source.kind == "binary" {
            let _ = db.set_protected_scope(&recipe.package.name, false);
        }
        discard_unreferenced_store(db, paths, &outcome.store_path);
    }
    result
}

/// Drops a store this command wrote when nothing names it.
fn discard_unreferenced_store(db: &db::Db, paths: &Paths, store: &std::path::Path) {
    let Ok((used, unreadable)) = install::referenced_stores(paths, db) else {
        return;
    };
    if unreadable > 0 {
        return;
    }
    let Some(name) = store
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
    else {
        return;
    };
    if used.contains(&name) {
        return;
    }
    if !matches!(store_in_use(store), Ok(false)) {
        return;
    }
    let _ = std::fs::remove_dir_all(store);
}

/// Removes an extracted payload when the command returns, however it returns.
#[derive(Default)]
struct TempPayload {
    path: Option<std::path::PathBuf>,
    work: Option<std::path::PathBuf>,
}

impl Drop for TempPayload {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
        if let Some(work) = self.work.take() {
            let _ = std::fs::remove_dir_all(work);
        }
    }
}

fn preflight_failures(targets: &[String]) -> BTreeMap<String, String> {
    // Keep preflight in the current thread. A scoped worker thread can leave
    // its /proc/self/task entry visible briefly after join; a subsequent
    // package unpack must fork, and the fork guard correctly refuses when it
    // observes that transient entry.
    let mut failures = BTreeMap::new();
    for target in targets {
        let path = std::path::Path::new(target);
        if !path.is_file() {
            continue;
        }
        if let Err(error) = crate::integrity::inspect_quiet(path) {
            failures.insert(target.clone(), format!("{error:#}"));
        }
    }
    failures
}

fn finish_batch(results: Vec<(String, Result<()>)>) -> Result<()> {
    let total = results.len();
    let mut failures = Vec::new();
    for (target, result) in results {
        match result {
            Ok(()) => {
                if total > 1 {
                    say!("batch    ok {target}");
                }
            }
            Err(error) => {
                failures.push((target, error));
            }
        }
    }
    if failures.is_empty() {
        return Ok(());
    }
    if failures.len() == 1 && total == 1 {
        return Err(failures.remove(0).1);
    }
    for (target, error) in &failures {
        say!("batch    failed {target}: {error:#}");
    }
    let code = failures
        .iter()
        .map(|(_, error)| crate::error::code_of(error))
        .find(|code| *code != crate::error::Code::Internal)
        .unwrap_or(crate::error::Code::Internal);
    let details = failures
        .iter()
        .map(|(target, error)| format!("{target}: {error:#}"))
        .collect::<Vec<_>>()
        .join("\n");
    Err(crate::error::Coded::new(
        code,
        format!("{} of {total} target(s) failed:\n{details}", failures.len()),
    )
    .into())
}

fn run_batch(
    targets: Vec<String>,
    preflight: BTreeMap<String, String>,
    mut action: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    let mut results = Vec::new();
    for target in targets {
        let result = match preflight.get(&target) {
            Some(error) => Err(anyhow::anyhow!(error.clone())),
            None => action(&target),
        };
        results.push((target, result));
    }
    finish_batch(results)
}

/// Routes an install between the host and an application container.
pub(crate) fn install_dispatch(
    targets: Vec<String>,
    container: bool,
    names: &InstallNames,
    paths: &Paths,
    db: &mut db::Db,
) -> Result<()> {
    if container && crate::cli::install_flags().dry_run {
        bail!("--dry-run is not supported with --container");
    }
    if names.any() && targets.len() > 1 {
        bail!("--name and --version accept a single bare ELF executable");
    }
    if container && names.any() {
        bail!("--name and --version apply only to a bare ELF host install, not --container");
    }
    let preflight = preflight_failures(&targets);
    run_batch(targets, preflight, |target| {
        if !crate::cli::install_flags().dry_run {
            crate::install::recover_before_write(paths, db, false)?;
        }
        if container {
            if is_container_archive(std::path::Path::new(target)) {
                install_container_archive(paths, target)
            } else {
                install_source_container(paths, db, target.to_string())
            }
        } else {
            install_cmd(paths, db, target.to_string(), names)
        }
    })
}

pub(crate) fn upgrade_dispatch(
    targets: Vec<String>,
    container: bool,
    names: &InstallNames,
    paths: &Paths,
    db: &mut db::Db,
) -> Result<()> {
    if container && crate::cli::install_flags().dry_run {
        bail!("--dry-run is not supported with --container");
    }
    if names.any() && targets.len() > 1 {
        bail!("--name and --version accept a single bare ELF executable");
    }
    if container && names.any() {
        bail!("--name and --version apply only to a bare ELF host install, not --container");
    }
    let preflight = preflight_failures(&targets);
    run_batch(targets, preflight, |target| {
        if !crate::cli::install_flags().dry_run {
            crate::install::recover_before_write(paths, db, false)?;
        }
        if container {
            if is_container_archive(std::path::Path::new(target)) {
                upgrade_container_archive(paths, target)
            } else {
                upgrade_source_container(paths, db, target.to_string())
            }
        } else {
            upgrade_cmd(paths, db, target.to_string(), names)
        }
    })
}
