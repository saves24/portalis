use super::*;
use super::report;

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

/// Builds a source archive in the build sandbox and turns the result into a container.
pub(crate) fn install_source_container(paths: &Paths, db: &mut db::Db, target: String) -> Result<()> {
    install_source_container_mode(paths, db, target, false)
}

pub(crate) fn upgrade_source_container(paths: &Paths, db: &mut db::Db, target: String) -> Result<()> {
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
    let ResolvedInstall {
        name: _name,
        recipe,
        recipe_path,
        source_path,
        payload: _payload,
        local_flags,
        pending_recipe: _pending,
        archive_sha256,
        recipe_temporary: _recipe_temporary,
        archive_copy: _archive_copy,
    } = resolve_install(paths, db, &target, &flags, HostMode::Container, &names)?;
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
    report::report_container(paths, &installed);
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
    report::report_container(paths, &installed);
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
    report::report_container(paths, &installed);
    Ok(())
}

pub(crate) fn upgrade_container_archives(paths: &Paths, targets: Vec<String>) -> Result<()> {
    let preflight = preflight_failures(&targets);
    run_batch(targets, preflight, |target| {
        upgrade_container_archive(paths, target)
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
