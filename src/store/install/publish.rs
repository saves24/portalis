use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::super::layout;
use super::entries::{
    active_command_launchers, archived_command_launchers, ensure_store_destination_absent,
    find_host_entry, logical_path, read_optional_entry, restore_entry,
};
use super::state::{preserve_store_state, write_config_baseline};
use super::Installed;
use crate::paths::Paths;
use crate::store::plan::StorePlan;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct LauncherBackup {
    pub(super) path: String,
    pub(super) before: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct PublishJournal {
    pub(super) committed: bool,
    pub(super) id: String,
    pub(super) name: String,
    pub(super) qualified: Option<Vec<u8>>,
    pub(super) activate_bare: bool,
    pub(super) bare: Option<Vec<u8>>,
    #[serde(default)]
    pub(super) bare_path: Option<String>,
    #[serde(default)]
    pub(super) active_path: Option<String>,
    #[serde(default)]
    pub(super) archived_path: Option<String>,
    #[serde(default)]
    pub(super) archived_id: Option<String>,
    #[serde(default)]
    pub(super) archived_qualified: Option<Vec<u8>>,
    #[serde(default)]
    pub(super) archived_manifest: Option<Vec<u8>>,
    #[serde(default)]
    pub(super) launcher_backups: Vec<LauncherBackup>,
}

const PUBLISH_PREFIX: &str = ".publish-tx-";
const PUBLISH_JOURNAL: &str = "journal.json";
const PUBLISH_JOURNAL_TEMP: &str = "journal.json.tmp";
static PUBLISH_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn launcher_backups_for(paths: &Paths, paths_to_backup: &[PathBuf]) -> Result<Vec<LauncherBackup>> {
    let mut seen = std::collections::BTreeSet::new();
    let mut backups = Vec::new();
    for path in paths_to_backup {
        let logical = logical_path(paths, path);
        if !seen.insert(logical.clone()) {
            continue;
        }
        let before = read_optional_entry(path)?;
        backups.push(LauncherBackup {
            path: logical,
            before,
        });
    }
    Ok(backups)
}

fn validate_user_scope_plan(
    paths: &Paths,
    plan: &StorePlan,
    detected: &crate::store::detect::RuntimeCapability,
) -> Result<()> {
    if !paths.is_user() {
        return Ok(());
    }
    let privileged: Vec<String> = plan
        .privileged_entries()
        .into_iter()
        .map(|entry| entry.target.clone())
        .collect();
    if !privileged.is_empty() {
        bail!(
            "user scope cannot install setuid/setgid or capability targets ({})；请在 system/root 作用域安装",
            privileged.join(", ")
        );
    }
    if plan.package_lifecycle.iter().any(|lifecycle| {
        !lifecycle.scripts.is_empty()
            || !lifecycle.triggers.is_empty()
            || !lifecycle.intercepted_services.is_empty()
    }) {
        bail!("user scope cannot run system package lifecycle hooks；请在 system/root 作用域安装");
    }
    let mut integration = Vec::new();
    for (label, items) in [
        ("systemd", &detected.services),
        ("sysusers", &detected.sysusers),
        ("tmpfiles", &detected.tmpfiles),
        ("udev", &detected.udev),
        ("dbus", &detected.dbus),
        ("firmware", &detected.firmware),
        ("kernel_modules", &detected.kernel_modules),
    ] {
        if !items.is_empty() {
            integration.push(format!("{label}: {}", items.join(", ")));
        }
    }
    if detected.requires_init {
        integration.push("requires_init".to_string());
    }
    for entry in &plan.entries {
        let target = entry.target.as_str();
        if target.starts_with("/usr/local/lib/systemd/system/")
            || target.starts_with("/usr/local/lib/sysusers.d/")
            || target.starts_with("/usr/local/lib/tmpfiles.d/")
            || target.starts_with("/etc/systemd/")
        {
            integration.push(format!("system path: {target}"));
        }
    }
    if !integration.is_empty() {
        bail!(
            "user scope only supports self-contained software; system integration is not supported ({})；请在 system/root 作用域安装",
            integration.join("; ")
        );
    }
    Ok(())
}

/// Writes the manifest, publishes the staging directory, and installs the
/// entry launcher.
pub(crate) fn publish_store(
    paths: &Paths,
    staging: &tempfile::TempDir,
    id: String,
    archive_sha256: String,
    plan: StorePlan,
    entry: Option<String>,
) -> Result<Installed> {
    publish_store_layers(paths, staging, id, archive_sha256, plan, entry, Vec::new())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn publish_store_layers(
    paths: &Paths,
    staging: &tempfile::TempDir,
    id: String,
    archive_sha256: String,
    mut plan: StorePlan,
    entry: Option<String>,
    dependency_layers: Vec<layout::DependencyLayer>,
) -> Result<Installed> {
    layout::validate_dependency_layers(paths, Some(&id), &dependency_layers)?;
    let cas_root = layout::cas(paths);
    if cas_root.is_dir() {
        crate::util::sync_filesystem(&cas_root)
            .with_context(|| format!("syncing {}", cas_root.display()))?;
    }
    let name = plan.metadata.name.clone();
    let version = plan.metadata.version.clone();
    let host_entry = find_host_entry(&plan);
    let detected = crate::store::detect::inspect(&plan);
    validate_user_scope_plan(paths, &plan, &detected)?;
    let detected_services = detected.services.clone();
    let detected_sysusers = detected.sysusers.clone();
    let detected_tmpfiles = detected.tmpfiles.clone();
    let mut active_commands = detected.commands.clone();
    if active_commands.is_empty() {
        if let Some(entry) = &entry {
            active_commands.push(entry.clone());
        }
    }
    let payload = staging.path().join("root");
    fs::set_permissions(&payload, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("setting permissions on {}", payload.display()))?;
    let directory = layout::directory_name(&name, &version, &id);
    let destination = layout::active_store_path(paths, &name, &directory);
    if let Some(parent) = destination.parent() {
        layout::ensure_store_parent(paths, parent)?;
    }
    ensure_store_destination_absent(&destination)?;

    if let Err(error) = write_config_baseline(paths, &name, &id, &payload) {
        crate::util::warn(format_args!(
            "configuration baseline was not saved: {error:#}"
        ));
    }
    let manifest_problems = layout::store_manifest_problems(paths);
    if !manifest_problems.is_empty() {
        bail!(
            "refusing to publish while store manifests are unreadable: {}",
            manifest_problems.join("; ")
        );
    }
    let all_entries = layout::list_entries(paths)?;
    if let Some(same) = all_entries.iter().find(|entry| entry.id == id) {
        let state = if same.archived { "archived" } else { "active" };
        bail!(
            "store {} already exists ({state}); refusing to create a duplicate",
            layout::selector(&name, &same.id)
        );
    }
    let existing: Vec<_> = all_entries
        .iter()
        .filter(|entry| !entry.archived && entry.manifest.plan.metadata.name == name)
        .cloned()
        .collect();
    if existing.len() > 1 {
        bail!("more than one active store for {name}; refusing to replace them");
    }
    let previous = existing.first().cloned();
    let archive = if let Some(previous) = &previous {
        let Some(previous_name) = previous.path.file_name() else {
            bail!("active store path has no directory name");
        };
        let archive = layout::archive_store_path(paths, &name, &previous_name.to_string_lossy());
        ensure_store_destination_absent(&archive)?;
        if let Some(parent) = archive.parent() {
            layout::ensure_archive_parent(paths, parent)?;
        }
        Some(archive)
    } else {
        None
    };
    let active_launchers =
        active_command_launchers(paths, &plan, &name, &id, &active_commands, &all_entries)?;
    let active_bare_paths: Vec<PathBuf> = active_launchers
        .iter()
        .filter(|spec| spec.activate_bare)
        .filter_map(|spec| spec.bare.clone())
        .collect();
    let (archived_launchers, archived_removals, mut touched) = match &previous {
        Some(previous) => archived_command_launchers(paths, previous, &active_bare_paths)?,
        None => (Vec::new(), Vec::new(), Vec::new()),
    };
    for spec in &active_launchers {
        touched.push(spec.qualified.clone());
        if spec.activate_bare {
            if let Some(bare) = &spec.bare {
                touched.push(bare.clone());
            }
        }
    }
    touched.extend(archived_launchers.iter().map(|spec| spec.qualified.clone()));
    touched.extend(archived_removals.iter().cloned());
    let launcher_backups = launcher_backups_for(paths, &touched)?;
    let record = PublishJournal {
        committed: false,
        id: id.clone(),
        name: name.clone(),
        qualified: None,
        activate_bare: false,
        bare: None,
        bare_path: None,
        active_path: previous
            .as_ref()
            .map(|entry| logical_path(paths, &entry.path)),
        archived_path: archive.as_ref().map(|path| logical_path(paths, path)),
        archived_id: previous.as_ref().map(|entry| entry.id.clone()),
        archived_qualified: None,
        archived_manifest: previous
            .as_ref()
            .map(|entry| fs::read(entry.path.join("manifest.json")))
            .transpose()
            .context("reading the previous store manifest")?,
        launcher_backups,
    };
    if let Some(previous) = previous.as_ref() {
        crate::file_capability::ensure_tree_absent(
            &previous.path,
            &format!("existing store {} before replacement", previous.id),
        )?;
    }
    let transaction = create_publish_transaction(paths, &record)?;
    if let Some(previous) = previous.as_ref() {
        if let Err(error) = preserve_store_state(paths, previous, &payload) {
            return Err(fail_publish(paths, &transaction, &record, error));
        }
    }
    let prepared_accounts =
        match crate::store::accounts::prepare_store_accounts(paths, &id, &payload, &detected) {
            Ok(accounts) => accounts,
            Err(error) => return Err(fail_publish(paths, &transaction, &record, error)),
        };
    if let Err(error) =
        crate::store::lifecycle::reconcile_plan(&mut plan, &payload, Some(&cas_root))
    {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    if let Err(error) = crate::store::permissions::validate_plan_permissions_scope(&plan, paths.is_user()) {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    if let Err(error) = crate::file_capability::ensure_tree_absent(
        &payload,
        &format!("staged store {name} {version}"),
    ) {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    if let Err(error) = crate::store::root::validate_store_tree(&payload) {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    if let Err(error) = layout::validate_dependency_layers(paths, Some(&id), &dependency_layers) {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    if let Err(error) = layout::write_manifest_at_with_host_layers(
        &payload.join("manifest.json"),
        &id,
        archive_sha256,
        entry.clone(),
        host_entry.clone(),
        &plan,
        false,
        dependency_layers,
    ) {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    if let Err(error) = layout::record_runtime_capability(&payload.join("manifest.json"), detected)
    {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    if !crate::store::launcher::runtime_available(paths)
        && previous.is_some()
        && record
            .launcher_backups
            .iter()
            .any(|backup| backup.before.is_some())
    {
        return Err(fail_publish(
            paths,
            &transaction,
            &record,
            anyhow::anyhow!(
                "no store runtime is available; refusing to publish {name} because existing command launchers would become stale"
            ),
        ));
    }
    if let Some(previous) = previous.as_ref() {
        let archive = archive.as_ref().expect("archive path for previous store");
        if let Err(error) = fs::rename(&previous.path, archive) {
            return Err(fail_publish(
                paths,
                &transaction,
                &record,
                anyhow::anyhow!("archiving {}: {error}", previous.path.display()),
            ));
        }
        if let Err(error) = layout::mark_active(paths, &previous.id, false) {
            return Err(fail_publish(paths, &transaction, &record, error));
        }
    }

    if let Err(error) = std::fs::rename(&payload, &destination) {
        return Err(fail_publish(
            paths,
            &transaction,
            &record,
            anyhow::anyhow!("publishing {}: {error}", destination.display()),
        ));
    }
    if let Err(error) = crate::file_capability::ensure_tree_absent(
        &destination,
        &format!("published store {name} {version}"),
    ) {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    if let Err(error) = crate::util::sync_dir(&layout::stores(paths)) {
        return Err(fail_publish(paths, &transaction, &record, error.into()));
    }
    let runtime_available = crate::store::launcher::runtime_available(paths);
    let forward = (|| -> Result<()> {
        if runtime_available {
            if let (Some(previous), Some(archive)) = (previous.as_ref(), archive.as_ref()) {
                if !archived_launchers.is_empty() || !archived_removals.is_empty() {
                    crate::store::host_integration::write_launchers(
                        paths,
                        &previous.id,
                        archive,
                        &previous.manifest.plan.metadata.name,
                        &archived_launchers,
                        &archived_removals,
                    )?;
                }
                crate::store::host_integration::release_launcher_ownership(
                    paths,
                    &previous.id,
                    &active_bare_paths,
                )?;
            }
            if !active_launchers.is_empty() {
                crate::store::host_integration::write_launchers(
                    paths,
                    &id,
                    &destination,
                    &name,
                    &active_launchers,
                    &[],
                )?;
            }
        } else if !active_launchers.is_empty() {
            crate::util::warn(format_args!(
                "no store runtime is available; {} was published without runnable command launchers",
                layout::selector(&name, &id)
            ));
        }
        Ok(())
    })();
    if let Err(error) = forward {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    if let Err(error) = layout::mark_active(paths, &id, true) {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    commit_publish(paths, &transaction, &record)?;
    let mut host_integration_incomplete = false;
    if let Err(error) = crate::store::accounts::apply_store_accounts(paths, &prepared_accounts) {
        crate::util::warn(format_args!(
            "host service account integration was not completed: {error:#}"
        ));
        host_integration_incomplete = true;
    }
    if let Err(error) = crate::store::host_integration::integrate_systemd_units(
        paths,
        &id,
        &destination,
        &name,
        &detected_services,
    ) {
        crate::util::warn(format_args!(
            "host service integration was not completed: {error:#}"
        ));
        host_integration_incomplete = true;
    }
    if let Err(error) = crate::store::host_integration::integrate_systemd_configs(
        paths,
        &id,
        &destination,
        &name,
        &detected_sysusers,
        "/usr/local/lib/sysusers.d",
    ) {
        crate::util::warn(format_args!(
            "host sysusers integration was not completed: {error:#}"
        ));
        host_integration_incomplete = true;
    }
    if let Err(error) = crate::store::host_integration::integrate_systemd_configs(
        paths,
        &id,
        &destination,
        &name,
        &detected_tmpfiles,
        "/usr/local/lib/tmpfiles.d",
    ) {
        crate::util::warn(format_args!(
            "host tmpfiles integration was not completed: {error:#}"
        ));
        host_integration_incomplete = true;
    }
    if let (Some(previous), Some(archive)) = (previous.as_ref(), archive.as_ref()) {
        if host_integration_incomplete {
            crate::util::warn(format_args!(
                "host integration for archived {} was retained because the new store integration is incomplete",
                layout::selector(&name, &previous.id)
            ));
        } else if let Err(error) = crate::store::host_integration::release_archived_host_integration(
            paths,
            &previous.id,
            &previous.path,
            archive,
        ) {
            crate::util::warn(format_args!(
                "host integration cleanup for archived {} was not completed: {error:#}",
                layout::selector(&name, &previous.id)
            ));
        }
    }
    crate::group::sync_after_store_change(paths);
    Ok(Installed {
        id,
        plan,
        entry,
        runtime_available,
    })
}

fn valid_publish_id(id: &str) -> bool {
    !id.is_empty() && id != "." && id != ".." && !id.contains('/') && !id.contains('\0')
}

fn valid_journal_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\0')
}

pub(super) fn create_publish_transaction(
    paths: &Paths,
    record: &PublishJournal,
) -> Result<PathBuf> {
    validate_publish_journal(record)?;
    use std::os::unix::fs::DirBuilderExt;
    let stores = layout::stores(paths);
    fs::create_dir_all(&stores).with_context(|| format!("creating {}", stores.display()))?;
    for _ in 0..100 {
        let sequence = PUBLISH_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let transaction = stores.join(format!("{PUBLISH_PREFIX}{}-{sequence}", std::process::id()));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&transaction) {
            Ok(()) => {
                crate::util::sync_dir(&stores)?;
                match write_publish_journal(&transaction, record) {
                    Ok(()) => return Ok(transaction),
                    Err(error) => {
                        let _ = remove_publish_transaction(&transaction);
                        return Err(error);
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("creating {}", transaction.display()))
            }
        }
    }
    bail!("could not allocate a unique store publication transaction directory")
}

fn write_publish_journal(transaction: &Path, record: &PublishJournal) -> Result<()> {
    let journal_path = transaction.join(PUBLISH_JOURNAL);
    let temporary = transaction.join(PUBLISH_JOURNAL_TEMP);
    let body = serde_json::to_vec(record).context("serializing the publication journal")?;
    let mut created = false;
    let result = (|| -> Result<()> {
        let mut file = crate::util::create_private(&temporary)?;
        created = true;
        file.write_all(&body)
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("flushing {}", temporary.display()))?;
        fs::rename(&temporary, &journal_path)
            .with_context(|| format!("publishing {}", journal_path.display()))?;
        crate::util::sync_dir(transaction)?;
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn read_publish_journal(transaction: &Path) -> Result<PublishJournal> {
    let path = transaction.join(PUBLISH_JOURNAL);
    let body = crate::util::read_regular_nofollow(&path)?;
    serde_json::from_slice(&body).with_context(|| format!("parsing {}", path.display()))
}

fn validate_publish_journal(record: &PublishJournal) -> Result<()> {
    if !valid_publish_id(&record.id) {
        bail!("invalid store id in publication journal: {:?}", record.id);
    }
    if !valid_journal_name(&record.name) {
        bail!(
            "invalid package name in publication journal: {:?}",
            record.name
        );
    }
    if record.bare.is_some() && !record.activate_bare {
        bail!("publication journal has an inconsistent bare-launcher record");
    }
    if record.active_path.is_some() != record.archived_path.is_some() {
        bail!("publication journal has an incomplete archive record");
    }
    for path in [
        &record.bare_path,
        &record.active_path,
        &record.archived_path,
    ]
    .into_iter()
    .flatten()
    {
        if !path.starts_with('/') || path.contains('\0') || path.contains('\n') {
            bail!("publication journal has an invalid path: {path:?}");
        }
    }
    for backup in &record.launcher_backups {
        if !backup.path.starts_with('/') || backup.path.contains('\0') || backup.path.contains('\n')
        {
            bail!(
                "publication journal has an invalid launcher path: {:?}",
                backup.path
            );
        }
    }
    Ok(())
}

fn remove_path_if_present(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => {
            fs::remove_dir_all(path).with_context(|| format!("removing {}", path.display()))
        }
        Ok(_) => fs::remove_file(path).with_context(|| format!("removing {}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", path.display())),
    }
}

fn rollback_publish(paths: &Paths, transaction: &Path, record: &PublishJournal) -> Result<()> {
    validate_publish_journal(record)?;
    let destination = if let Some(entry) = layout::list_active_entries(paths)?
        .into_iter()
        .find(|entry| entry.id == record.id)
    {
        Some(entry.path)
    } else {
        let group = layout::stores(paths).join(&record.name);
        let suffix = format!("@{}", layout::short_id(&record.id));
        let mut matches = Vec::new();
        if let Ok(entries) = fs::read_dir(&group) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy().ends_with(&suffix) {
                    matches.push(entry.path());
                }
            }
        }
        if matches.len() == 1 {
            matches.pop()
        } else {
            None
        }
    };
    if let Some(destination) = destination {
        remove_path_if_present(&destination)?;
    }
    let legacy = layout::stores(paths).join(&record.id);
    if legacy.exists() {
        remove_path_if_present(&legacy)?;
    }
    if let (Some(active), Some(archived)) = (&record.active_path, &record.archived_path) {
        let active = paths.under_path(Path::new(active));
        let archived = paths.under_path(Path::new(archived));
        if let Some(parent) = active.parent() {
            layout::ensure_store_parent(paths, parent)?;
        }
        if archived.exists() {
            fs::rename(&archived, &active)
                .with_context(|| format!("restoring active store {}", active.display()))?;
        }
    }
    crate::util::sync_dir(&layout::stores(paths))?;
    if let (Some(archived_id), Some(archived)) = (&record.archived_id, &record.archived_path) {
        let archived = paths.under_path(Path::new(archived));
        let qualified =
            layout::qualified_launcher(paths, &record.name, layout::short_id(archived_id));
        restore_entry(&qualified, record.archived_qualified.as_deref())?;
        if let Some(bytes) = &record.archived_manifest {
            let manifest: crate::store::layout::Manifest =
                serde_json::from_slice(bytes).context("parsing the archived manifest snapshot")?;
            layout::write_manifest(paths, archived_id, &manifest)?;
        }
        let _ = archived;
    }
    let qualified = layout::qualified_launcher(paths, &record.name, layout::short_id(&record.id));
    restore_entry(&qualified, record.qualified.as_deref())?;
    if record.activate_bare {
        let bare = record
            .bare_path
            .as_deref()
            .map(Path::new)
            .map(|path| paths.under_path(path))
            .unwrap_or_else(|| layout::bare_launcher(paths, &record.name));
        restore_entry(&bare, record.bare.as_deref())?;
    }
    for backup in &record.launcher_backups {
        restore_entry(
            &paths.under_path(Path::new(&backup.path)),
            backup.before.as_deref(),
        )?;
    }
    remove_publish_transaction(transaction)
}

fn fail_publish(
    paths: &Paths,
    transaction: &Path,
    record: &PublishJournal,
    cause: anyhow::Error,
) -> anyhow::Error {
    match rollback_publish(paths, transaction, record) {
        Ok(()) => cause,
        Err(rollback) => anyhow::anyhow!(
            "store publication failed: {cause:#}; rollback of {} failed: {rollback:#}",
            layout::directory(paths, &record.id).display()
        ),
    }
}

fn commit_publish(paths: &Paths, transaction: &Path, record: &PublishJournal) -> Result<()> {
    let committed = PublishJournal {
        committed: true,
        ..record.clone()
    };
    if let Err(error) = write_publish_journal(transaction, &committed) {
        return Err(fail_publish(
            paths,
            transaction,
            record,
            anyhow::anyhow!("committing store publication: {error:#}"),
        ));
    }
    if let Err(error) = remove_publish_transaction(transaction) {
        crate::util::warn(format_args!(
            "the publication journal {} was kept: {error:#}",
            transaction.display()
        ));
    }
    Ok(())
}

fn remove_publish_transaction(transaction: &Path) -> Result<()> {
    match fs::remove_dir_all(transaction) {
        Ok(()) => {
            if let Some(parent) = transaction.parent() {
                crate::util::sync_dir(parent)?;
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", transaction.display())),
    }
}

/// Replays publication transactions left by a process or system failure.
pub(crate) fn recover_publish(paths: &Paths) -> Result<()> {
    let directory = layout::stores(paths);
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", directory.display()))
        }
    };
    let mut transactions = Vec::new();
    for entry in entries {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.starts_with(PUBLISH_PREFIX) {
            transactions.push(entry.path());
        }
    }
    transactions.sort();
    for transaction in transactions {
        recover_publish_transaction(paths, &transaction)?;
    }
    Ok(())
}

fn recover_publish_transaction(paths: &Paths, transaction: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(transaction)
        .with_context(|| format!("inspecting {}", transaction.display()))?;
    if !metadata.file_type().is_dir() {
        bail!(
            "store publication transaction is not a directory: {}",
            transaction.display()
        );
    }
    let record = match read_publish_journal(transaction) {
        Ok(record) => record,
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            let contents = fs::read_dir(transaction)?
                .map(|entry| entry.map(|entry| entry.file_name()))
                .collect::<std::io::Result<Vec<_>>>()?;
            if contents.is_empty() {
                return remove_publish_transaction(transaction);
            }
            if contents.len() == 1 && contents[0].to_str() == Some(PUBLISH_JOURNAL_TEMP) {
                fs::remove_file(transaction.join(PUBLISH_JOURNAL_TEMP))?;
                return remove_publish_transaction(transaction);
            }
            bail!(
                "store publication transaction has no journal: {}; refusing automatic recovery",
                transaction.display()
            );
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!("reading {}", transaction.join(PUBLISH_JOURNAL).display())
            })
        }
    };
    validate_publish_journal(&record)?;
    let result = if record.committed {
        remove_publish_transaction(transaction)
    } else {
        rollback_publish(paths, transaction, &record)
    };
    if result.is_ok() {
        let qualified =
            layout::qualified_launcher(paths, &record.name, layout::short_id(&record.id));
        let _ = crate::store::remove::cleanup_launcher_temporaries(&qualified);
        if record.activate_bare {
            let _ = crate::store::remove::cleanup_launcher_temporaries(&layout::bare_launcher(
                paths,
                &record.name,
            ));
        }
        for backup in &record.launcher_backups {
            let _ = crate::store::remove::cleanup_launcher_temporaries(
                &paths.under_path(Path::new(&backup.path)),
            );
        }
    }
    result
}
