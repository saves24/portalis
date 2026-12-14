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

mod remove;

pub(crate) use remove::{container_remove, remove_dispatch, RemoveOptions};

type ResolvedInstall = (
    String,
    crate::recipe::Recipe,
    std::path::PathBuf,
    std::path::PathBuf,
    TempPayload,
    Option<build::LocalFlags>,
    Option<PendingRecipe>,
    String,
    Option<tempfile::TempDir>,
    Option<crate::distro::PackageCopy>,
);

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
        warn_deb_compatibility(derived, mode);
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
    Ok((
        name,
        recipe,
        recipe_path,
        source_path,
        payload,
        local_flags,
        pending_recipe,
        archive_sha256
            .map(|digest| digest.sha256)
            .unwrap_or_default(),
        recipe_temporary,
        archive_copy,
    ))
}

fn warn_deb_compatibility(derived: &crate::derive::Derived, mode: HostMode) {
    if derived.deb_depends.is_empty() && derived.deb_maintainer_scripts.is_empty() {
        return;
    }
    let package = &derived.recipe.package;
    if mode != HostMode::Container && !derived.deb_depends.is_empty() {
        crate::util::warn(format_args!(
            "Debian Depends/Pre-Depends for {} {} are not installed automatically: {}; \
             install the required packages separately if they are not already present",
            package.name,
            package.version,
            derived.deb_depends.join("; ")
        ));
    }
    if !derived.deb_maintainer_scripts.is_empty() {
        crate::util::warn(format_args!(
            "Debian maintainer scripts for {} {} are present but are not executed: {}",
            package.name,
            package.version,
            derived.deb_maintainer_scripts.join(", ")
        ));
    }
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

fn report_install_plan(
    recipe: &crate::recipe::Recipe,
    _recipe_path: &std::path::Path,
    outcome: &build::BuildOutcome,
    paths: &Paths,
) {
    let root = paths.target_root();
    let mut existing = 0usize;
    let mut top_level: BTreeMap<String, usize> = BTreeMap::new();
    for file in &outcome.manifest.files {
        let live = crate::links::live_path(&root, &file.path);
        if std::fs::symlink_metadata(&live).is_ok() {
            existing += 1;
        }
        if let Some(component) = top_level_component(&file.path) {
            *top_level.entry(component).or_default() += 1;
        }
    }
    for directory in &outcome.manifest.dirs {
        if let Some(component) = top_level_component(&directory.path) {
            *top_level.entry(component).or_default() += 1;
        }
    }
    let store_only = crate::stage::store::store_only(&outcome.store_path);
    let locations = if store_only {
        format!("store only ({})", outcome.store_path.display())
    } else if top_level.is_empty() {
        "none".to_string()
    } else {
        top_level.keys().cloned().collect::<Vec<_>>().join(", ")
    };
    let deferred = install::activation_blocked(paths, &outcome.manifest.files).unwrap_or(false);
    let trust = if recipe.source.kind == "binary" {
        if recipe.source.file.to_ascii_lowercase().ends_with(".deb") {
            "prebuilt Debian package; structure checked, no publisher signature verified"
        } else {
            "prebuilt; not verified"
        }
    } else {
        "built here; local source hash pin (not a publisher signature)"
    };
    eprintln!(
        "Install plan\n  Package: {} {}\n  Source: {}\n  Will add: {} files\n  Will replace: {} existing files\n  Locations: {locations}\n  Verification: {trust}\n  Apply: {}",
        recipe.package.name,
        recipe.package.version,
        recipe.source.file,
        outcome.manifest.files.len().saturating_sub(existing),
        existing,
        if deferred {
            "at shutdown"
        } else {
            "now"
        }
    );
}

fn top_level_component(path: &str) -> Option<String> {
    let component = path.trim_start_matches('/').split('/').next()?;
    if component.is_empty() {
        None
    } else {
        Some(format!("/{component}"))
    }
}

fn report_activation(
    recipe: &crate::recipe::Recipe,
    outcome: &build::BuildOutcome,
    paths: &Paths,
    db: &mut db::Db,
) -> Result<()> {
    let active = db.package(&recipe.package.name)?.is_some();
    if active {
        match elf::record_elf_links(db, &recipe.package.name) {
            Ok(()) => {
                if let Err(error) = db.mark_indexed() {
                    crate::util::warn(format_args!("index state not recorded: {error}"));
                }
            }
            Err(error) => crate::util::warn(format_args!("library edges not recorded: {error}")),
        }
    }
    report_reclaimable_stores(paths, db);
    if install::activation_blocked(paths, &outcome.manifest.files)? {
        let unit = paths.shutdown_unit();
        if !unit.exists() {
            crate::util::warn(format_args!(
                "files are in use and {} is absent; \
                     this transaction will not be applied until the shutdown unit is enabled",
                unit.display()
            ));
        }
        say!(
            "staged   {} {} from {} (files in use; applied at shutdown)",
            recipe.package.name,
            recipe.package.version,
            outcome.store_path.display()
        );
        json::done(serde_json::json!({
            "package": recipe.package.name,
            "version": recipe.package.version,
            "store": outcome.store_path.display().to_string(),
            "applied": false,
        }));
    } else if install::activate_pending_named(db, paths, &recipe.package.name)? > 0 {
        let units = installed_systemd_units(db, paths, &recipe.package.name)?;
        let expected_units = outcome
            .manifest
            .files
            .iter()
            .filter_map(|file| crate::policy::installed_systemd_unit_name(&file.path))
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let complete = units.len() == expected_units;
        let installed_files = db.files_of(&recipe.package.name)?.len();
        say!(
            "applied  {} {} from {}",
            recipe.package.name,
            recipe.package.version,
            outcome.store_path.display()
        );
        if !complete {
            say!(
                "         {} systemd unit(s) were not installed; the package is incomplete",
                expected_units.saturating_sub(units.len())
            );
        }
        if !units.is_empty() {
            say!("Installed systemd units:");
            for unit in &units {
                say!("  {unit}");
            }
        }
        json::done(serde_json::json!({
            "package": recipe.package.name,
            "version": recipe.package.version,
            "store": outcome.store_path.display().to_string(),
            "files": installed_files,
            "applied": true,
            "complete": complete,
            "systemd_units": units,
        }));
    } else {
        // the activation kept the package staged and said why
        json::done(serde_json::json!({
            "package": recipe.package.name,
            "version": recipe.package.version,
            "store": outcome.store_path.display().to_string(),
            "applied": false,
        }));
    }
    Ok(())
}

/// Unit names whose live link exists for this package. Skipped units are not
/// in the ledger, so they are not reported as installed.
fn installed_systemd_units(db: &db::Db, paths: &Paths, package: &str) -> Result<Vec<String>> {
    let root = paths.target_root();
    let mut units = Vec::new();
    for (path, _sha, _target, _mode) in db.files_of(package)? {
        let Some(name) = crate::policy::installed_systemd_unit_name(&path) else {
            continue;
        };
        if crate::links::live_path(&root, &path).exists() {
            units.push(name);
        }
    }
    units.sort();
    units.dedup();
    Ok(units)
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
    let (
        _name,
        recipe,
        recipe_path,
        source_path,
        _payload,
        local_flags,
        pending_recipe,
        archive_sha256,
        _recipe_temporary,
        _archive_copy,
    ) = resolve_install(paths, db, &target, &flags, mode, names)?;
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
        report_install_plan(&recipe, &recipe_path, &outcome, paths);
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
        report_activation(&recipe, &outcome, paths, db)?;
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

/// Picks the host package index for a prebuilt Debian archive.
fn deb_container_host() -> Box<dyn crate::container::host::HostIndex> {
    if crate::util::trusted_program("dpkg-query").is_some()
        && std::path::Path::new("/var/lib/dpkg/status").is_file()
    {
        Box::new(crate::container::host::DpkgHost::new())
    } else {
        Box::new(crate::container::host::HostLibraryIndex)
    }
}

/// Picks the native package index for a source build.
fn source_container_host() -> Box<dyn crate::container::host::HostIndex> {
    crate::distro::native_host()
        .unwrap_or_else(|| Box::new(crate::container::host::HostLibraryIndex))
}

fn report_container(paths: &Paths, installed: &crate::container::install::Installed) {
    say!(
        "container {}",
        crate::container::layout::selector(&installed.plan.metadata.name, &installed.id)
    );
    say!(
        "package   {} {}",
        installed.plan.metadata.name,
        installed.plan.metadata.version
    );
    say!(
        "root      {}",
        crate::container::layout::root(paths, &installed.id).display()
    );
    if let Some(entry) = &installed.entry {
        say!("entry     {}", crate::container::layout::printable(entry));
    }
    if let Ok(manifest) = crate::container::layout::read_manifest(paths, &installed.id) {
        if let Some(capability) = manifest.runtime_capability.as_ref() {
            if capability.command_count > 1 {
                say!(
                    "commands  {} executable command(s) exposed as host launchers",
                    capability.command_count
                );
            }
            if capability.host_integration_required() {
                let mut pending = Vec::new();
                if !capability.services.is_empty() {
                    pending.push(format!("{} service unit(s)", capability.services.len()));
                }
                if !capability.sysusers.is_empty() {
                    pending.push(format!("{} sysusers file(s)", capability.sysusers.len()));
                }
                if !capability.tmpfiles.is_empty() {
                    pending.push(format!("{} tmpfiles file(s)", capability.tmpfiles.len()));
                }
                if !capability.udev.is_empty() {
                    pending.push(format!("{} udev rule(s)", capability.udev.len()));
                }
                if !capability.dbus.is_empty() {
                    pending.push(format!("{} D-Bus file(s)", capability.dbus.len()));
                }
                if !capability.firmware.is_empty() {
                    pending.push(format!("{} firmware file(s)", capability.firmware.len()));
                }
                if !capability.kernel_modules.is_empty() {
                    pending.push(format!("{} kernel module(s)", capability.kernel_modules.len()));
                }
                if capability.requires_init {
                    pending.push("init/systemd boot integration".into());
                }
                say!("host integration pending: {}", pending.join(", "));
                say!("         container body is installed; host-side integration is not complete");
            }
        }
    }
    if !installed.runtime_available {
        say!("runtime   unavailable: install pwrap, then switch to publish the launcher");
    }
}

/// Builds a source archive in the build sandbox and turns the result into a container.
fn install_source_container(paths: &Paths, db: &mut db::Db, target: String) -> Result<()> {
    install_source_container_mode(paths, db, target, false)
}

fn upgrade_source_container(paths: &Paths, db: &mut db::Db, target: String) -> Result<()> {
    install_source_container_mode(paths, db, target, true)
}

fn install_source_container_mode(
    paths: &Paths,
    db: &mut db::Db,
    target: String,
    upgrade: bool,
) -> Result<()> {
    let input = std::path::Path::new(&target);
    if input.is_file() && !crate::derive::has_archive_suffix(&target) && crate::elf::is_elf(input) {
        bail!("a bare ELF executable cannot be installed into a container");
    }
    let names = InstallNames::default();
    let flags = install_flags();
    let (
        _name,
        recipe,
        recipe_path,
        source_path,
        _payload,
        local_flags,
        _pending,
        archive_sha256,
        _recipe_temporary,
        _archive_copy,
    ) = resolve_install(paths, db, &target, &flags, HostMode::Container, &names)?;
    if recipe.source.kind == "binary" {
        require_prebuilt_trust(
            paths,
            Some(&recipe),
            &recipe.source.file,
            &format!(
                "prebuilt container {} {}",
                recipe.package.name, recipe.package.version
            ),
        )?;
    }
    if upgrade {
        ensure_container_upgrade(
            paths,
            &recipe.package.name,
            &recipe.package.version,
            &archive_sha256,
        )?;
    }
    let dep_stores = dependency_stores(&recipe, paths, db, flags.dry_run)?;
    let check_stores = transitive_dependency_stores(&recipe, paths, db)?;
    json::phase("build", &recipe.package.name, &recipe.package.version);
    util::note(&format!(
        "building {} {} with {} for an application container",
        recipe.package.name, recipe.package.version, recipe.build.system
    ));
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
    check::run(&recipe, &outcome, paths, &check_stores)?;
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
    let host = source_container_host();
    let installed = crate::container::source::install(paths, &recipe, &outcome, host.as_ref())?;
    if upgrade {
        let selector =
            crate::container::layout::selector(&installed.plan.metadata.name, &installed.id);
        crate::container::switch::switch(paths, &selector)?;
    }
    report_container(paths, &installed);
    json::done(serde_json::json!({
        "kind": "container",
        "container": crate::container::layout::selector(&installed.plan.metadata.name, &installed.id),
    }));
    Ok(())
}

/// True when the archive is a package format a container can be built from
/// without the host package database.
pub(crate) fn is_container_archive(archive: &std::path::Path) -> bool {
    crate::container::deb::is_deb(archive)
        || crate::container::arch::is_arch(archive)
        || crate::container::apk::is_apk(archive)
        || crate::container::rpm::is_rpm(archive)
}

/// Takes the private copy that is inspected, hashed and then passed to the
/// format installer. The caller's path is never used after this point.
fn private_container_copy(archive: &std::path::Path) -> Result<crate::distro::PackageCopy> {
    let name = if crate::container::rpm::is_rpm(archive) {
        "package.rpm"
    } else if crate::container::apk::is_apk(archive) {
        "package.apk"
    } else if crate::container::arch::is_arch(archive) {
        "package.pkg.tar"
    } else {
        "package.deb"
    };
    crate::distro::copy_package(archive, name, true)
}

fn container_recipe_constraints(
    archive: &std::path::Path,
) -> Result<(Vec<String>, Option<String>, Option<crate::recipe::Recipe>)> {
    let recipe = crate::resolve::sidecar_recipe_for(archive)?;
    let expected_digest = recipe.as_ref().map(|recipe| recipe.source.sha256.clone());
    if !crate::container::deb::is_deb(archive) {
        return Ok((Vec::new(), expected_digest, recipe));
    }
    let Some(recipe) = recipe else {
        return Ok((Vec::new(), None, None));
    };
    Ok((recipe.files.optional.clone(), expected_digest, Some(recipe)))
}

fn verify_container_copy_digest(
    archive: &std::path::Path,
    digest: &str,
    expected: &Option<String>,
) -> Result<()> {
    if let Some(expected) = expected {
        if !expected.eq_ignore_ascii_case(digest) {
            bail!(
                "container declaration for {} does not match the private archive copy\n  pinned {expected}\n  actual {digest}",
                archive.display()
            );
        }
    }
    Ok(())
}

fn install_container_archive_with_digest(
    paths: &Paths,
    archive: &std::path::Path,
    archive_sha256: &str,
    optional: &[String],
) -> Result<crate::container::install::Installed> {
    if crate::container::deb::is_deb(archive) {
        let host = deb_container_host();
        return crate::container::install::install(
            paths,
            archive,
            archive_sha256,
            host.as_ref(),
            optional,
        );
    }
    if crate::container::arch::is_arch(archive) {
        let host = source_container_host();
        return crate::container::arch::install(paths, archive, archive_sha256, host.as_ref());
    }
    if crate::container::apk::is_apk(archive) {
        let host = source_container_host();
        return crate::container::apk::install(paths, archive, archive_sha256, host.as_ref());
    }
    if crate::container::rpm::is_rpm(archive) {
        let host = source_container_host();
        return crate::container::rpm::install(paths, archive, archive_sha256, host.as_ref());
    }
    bail!("not a recognized container archive: {}", archive.display())
}

/// Installs a prebuilt container archive. The caller has already checked
/// `is_container_archive`, taken the state lock and recovered pending work.
pub(crate) fn install_container_archive(paths: &Paths, target: &str) -> Result<()> {
    let original = std::path::Path::new(target);
    let (optional, expected_digest, recipe) = container_recipe_constraints(original)?;
    let input = private_container_copy(original)?;
    let archive = input.archive.as_path();
    let digest = crate::integrity::inspect_named(archive, original)?.sha256;
    verify_container_copy_digest(original, &digest, &expected_digest)?;
    if let Some(recipe) = &recipe {
        require_prebuilt_trust(
            paths,
            Some(recipe),
            &recipe.source.file,
            &format!("container archive {}", original.display()),
        )?;
    } else {
        require_prebuilt_trust(
            paths,
            None,
            target,
            &format!("container archive {}", original.display()),
        )?;
    }
    let installed = install_container_archive_with_digest(paths, archive, &digest, &optional)?;
    report_container(paths, &installed);
    Ok(())
}

pub(crate) fn install_container_archives(paths: &Paths, targets: Vec<String>) -> Result<()> {
    let preflight = preflight_failures(&targets);
    run_batch(targets, preflight, |target| {
        install_container_archive(paths, target)
    })
}

fn choose_container_for_upgrade(
    paths: &Paths,
    name: &str,
) -> Result<crate::container::layout::ContainerEntry> {
    let mut entries: Vec<_> = crate::container::layout::list_entries(paths)?
        .into_iter()
        .filter(|entry| entry.manifest.plan.metadata.name == name)
        .collect();
    if entries.is_empty() {
        bail!(
            "{name} is not installed as an application container; use `moirse install --container` first"
        );
    }
    if let Some(active) = crate::container::layout::active_id(paths, name)? {
        if let Some(entry) = entries.iter().find(|entry| entry.id == active) {
            return Ok(entry.clone());
        }
    }
    if entries.len() == 1 {
        return Ok(entries.remove(0));
    }
    let selectors: Vec<String> = entries
        .iter()
        .map(|entry| crate::container::layout::selector(name, &entry.id))
        .collect();
    bail!(
        "several containers for {name} and no active instance; choose one explicitly: {}",
        selectors.join(", ")
    )
}

fn ensure_container_upgrade(
    paths: &Paths,
    name: &str,
    next_version: &str,
    next_digest: &str,
) -> Result<crate::container::layout::ContainerEntry> {
    let current = choose_container_for_upgrade(paths, name)?;
    if current.manifest.archive_sha256 == next_digest {
        bail!("{name} already has this archive installed");
    }
    let current_version = &current.manifest.plan.metadata.version;
    match crate::resolve::compare_versions(next_version, current_version) {
        Some(std::cmp::Ordering::Equal) => bail!(
            "{name} is already at version {current_version}; {next_version} is not a new version"
        ),
        Some(std::cmp::Ordering::Less) => bail!(
            "{name} {next_version} would be a downgrade from {current_version}; use `moirse rollback --container {name} {next_version}` instead"
        ),
        _ => {}
    }
    Ok(current)
}

pub(crate) fn upgrade_container_archive(paths: &Paths, target: &str) -> Result<()> {
    let original = std::path::Path::new(target);
    let (optional, expected_digest, recipe) = container_recipe_constraints(original)?;
    let input = private_container_copy(original)?;
    let archive = input.archive.as_path();
    let digest = crate::integrity::inspect_named(archive, original)?.sha256;
    verify_container_copy_digest(original, &digest, &expected_digest)?;
    if let Some(recipe) = &recipe {
        require_prebuilt_trust(
            paths,
            Some(recipe),
            &recipe.source.file,
            &format!("container archive {}", original.display()),
        )?;
    } else {
        require_prebuilt_trust(
            paths,
            None,
            target,
            &format!("container archive {}", original.display()),
        )?;
    }
    let metadata = crate::container::install::archive_metadata(archive)?;
    ensure_container_upgrade(paths, &metadata.name, &metadata.version, &digest)?;
    let installed = install_container_archive_with_digest(paths, archive, &digest, &optional)?;
    let selector = crate::container::layout::selector(&installed.plan.metadata.name, &installed.id);
    crate::container::switch::switch(paths, &selector)?;
    report_container(paths, &installed);
    Ok(())
}

pub(crate) fn upgrade_container_archives(paths: &Paths, targets: Vec<String>) -> Result<()> {
    let preflight = preflight_failures(&targets);
    run_batch(targets, preflight, |target| {
        upgrade_container_archive(paths, target)
    })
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

#[cfg(test)]
mod tests {
    use super::private_container_copy;

    #[test]
    fn the_container_copy_is_stable_and_keeps_the_sidecar() {
        let dir = tempfile::tempdir().expect("tempdir");
        let archive = dir.path().join("app.deb");
        std::fs::write(&archive, b"first").expect("archive");
        std::fs::write(archive.with_extension("deb.sha256"), b"pin").expect("sidecar");
        let copy = private_container_copy(&archive).expect("copy");
        std::fs::write(&archive, b"second").expect("replace original");
        assert_eq!(
            std::fs::read(copy.archive.as_path()).expect("copied bytes"),
            b"first"
        );
        assert_eq!(
            std::fs::read_to_string(copy.archive.with_extension("deb.sha256")).expect("sidecar"),
            "pin"
        );
    }
}
