use super::*;

pub(super) fn warn_deb_compatibility(derived: &crate::derive::Derived, mode: HostMode) {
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

pub(super) fn report_install_plan(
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

pub(super) fn top_level_component(path: &str) -> Option<String> {
    let component = path.trim_start_matches('/').split('/').next()?;
    if component.is_empty() {
        None
    } else {
        Some(format!("/{component}"))
    }
}

pub(super) fn report_activation(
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
pub(super) fn installed_systemd_units(db: &db::Db, paths: &Paths, package: &str) -> Result<Vec<String>> {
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

pub(super) fn report_container(paths: &Paths, installed: &crate::container::install::Installed) {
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
