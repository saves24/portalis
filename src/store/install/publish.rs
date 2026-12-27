use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::super::layout;
use super::entries::{ensure_store_destination_absent, find_host_entry};
use super::state::{preserve_store_state, write_config_baseline};
use super::Installed;
use crate::paths::Paths;
use crate::store::plan::StorePlan;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct PublishJournal {
    pub(super) committed: bool,
    #[serde(default)]
    pub(super) profile_synced: bool,
    pub(super) id: String,
    pub(super) name: String,
    #[serde(default)]
    pub(super) store_directory: Option<String>,
}

const PUBLISH_PREFIX: &str = ".publish-tx-";
const PUBLISH_JOURNAL: &str = "journal.json";
const PUBLISH_JOURNAL_TEMP: &str = "journal.json.tmp";
static PUBLISH_SEQUENCE: AtomicU64 = AtomicU64::new(0);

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
            "user scope cannot install setuid/setgid or capability targets ({}); install them from the system/root scope",
            privileged.join(", ")
        );
    }
    if plan.package_lifecycle.iter().any(|lifecycle| {
        !lifecycle.scripts.is_empty()
            || !lifecycle.triggers.is_empty()
            || !lifecycle.intercepted_services.is_empty()
    }) {
        bail!("user scope cannot run system package lifecycle hooks; install from the system/root scope");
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
            "user scope only supports self-contained software; system integration is not supported ({}); install from the system/root scope",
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
    _lock: &crate::util::WriteLock,
) -> Result<Installed> {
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
    let payload = staging.path().join("root");
    fs::set_permissions(&payload, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("setting permissions on {}", payload.display()))?;
    let directory = layout::directory_name(&name, &version, &id);
    let destination = layout::active_store_path(paths, &name, &directory);
    if let Some(parent) = destination.parent() {
        layout::ensure_store_parent(paths, parent)?;
    }
    let all_entries = layout::list_entries(paths)?;
    let existing_same = all_entries.iter().find(|entry| entry.id == id).cloned();
    if let Some(existing) = &existing_same {
        if existing.path != destination {
            bail!(
                "store {} already exists at a different location: {}",
                layout::selector(&name, &existing.id),
                existing.path.display()
            );
        }
        let users = crate::proc::processes_using_scoped(&existing.path, paths.is_user())?;
        if !users.is_empty() {
            let who: Vec<String> = users
                .iter()
                .take(5)
                .map(|(pid, command)| format!("{command}({pid})"))
                .collect();
            bail!(
                "{name} is in use by {}; close the running processes before reinstalling",
                who.join(", ")
            );
        }
    } else {
        ensure_store_destination_absent(&destination)?;
    }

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
    let previous = if let Some(existing) = &existing_same {
        Some(existing.clone())
    } else {
        crate::profile::active_store_id(paths, &name)?.and_then(|previous_id| {
            all_entries
                .iter()
                .find(|entry| entry.id == previous_id)
                .cloned()
        })
    };
    let record = PublishJournal {
        committed: false,
        profile_synced: false,
        id: id.clone(),
        name: name.clone(),
        store_directory: existing_same.as_ref().map(|_| directory.clone()),
    };
    let transaction = create_publish_transaction(paths, &record)?;
    if let Some(previous) = previous.as_ref() {
        if let Err(error) = preserve_store_state(paths, previous, &payload) {
            return Err(fail_publish(paths, &transaction, &record, error));
        }
    }
    if let Err(error) =
        crate::store::permissions::validate_plan_permissions_scope(&plan, paths.is_user())
    {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    let expected_capabilities = match plan.expected_capabilities() {
        Ok(expected) => expected,
        Err(error) => return Err(fail_publish(paths, &transaction, &record, error)),
    };
    if let Err(error) = crate::file_capability::ensure_tree_capabilities(
        &payload,
        &expected_capabilities,
        &format!("staged store {name} {version}"),
    ) {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    if let Err(error) = crate::store::root::validate_store_tree(&payload) {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    if let Err(error) = layout::write_manifest_at_with_host_payload(
        &payload.join("manifest.json"),
        &id,
        archive_sha256,
        entry.clone(),
        host_entry.clone(),
        &plan,
        false,
        false,
    ) {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    if let Err(error) = layout::record_runtime_capability(&payload.join("manifest.json"), detected)
    {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    if existing_same.is_some() {
        let backup = transaction.join("previous");
        if let Err(error) = fs::rename(&destination, &backup) {
            return Err(fail_publish(
                paths,
                &transaction,
                &record,
                anyhow::anyhow!("moving the existing store aside for reinstall: {error}"),
            ));
        }
        if let Err(error) = crate::util::sync_dir(&layout::stores(paths)) {
            return Err(fail_publish(paths, &transaction, &record, error.into()));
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
    if let Err(error) = crate::file_capability::ensure_tree_capabilities(
        &destination,
        &expected_capabilities,
        &format!("published store {name} {version}"),
    ) {
        return Err(fail_publish(paths, &transaction, &record, error));
    }
    if let Err(error) = crate::util::sync_dir(&layout::stores(paths)) {
        return Err(fail_publish(paths, &transaction, &record, error.into()));
    }
    commit_publish(paths, &transaction, &record)?;
    let selector = layout::selector(&name, &id);
    crate::profile::sync_after_store_change_with(paths, &[(name.clone(), id.clone())], _lock)
        .with_context(|| {
            format!(
                "store {} was published, but profile activation failed",
                selector
            )
        })?;
    if let Err(error) = mark_profile_synced(paths, &transaction, &record) {
        crate::util::warn(format_args!(
            "the publication journal {} was kept: {error:#}",
            transaction.display()
        ));
    }
    Ok(Installed {
        id,
        plan,
        entry,
        reinstalled: existing_same.is_some(),
    })
}

fn mark_profile_synced(_paths: &Paths, transaction: &Path, record: &PublishJournal) -> Result<()> {
    let synced = PublishJournal {
        committed: true,
        profile_synced: true,
        ..record.clone()
    };
    write_publish_journal(transaction, &synced)?;
    remove_publish_transaction(transaction)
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
    if let Some(dir) = &record.store_directory {
        if !valid_publish_id(dir) {
            bail!("invalid store directory in publication journal: {:?}", dir);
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
    if let Some(directory) = &record.store_directory {
        let destination = layout::active_store_path(paths, &record.name, directory);
        let backup = transaction.join("previous");
        match fs::symlink_metadata(&backup) {
            Ok(meta) if meta.file_type().is_dir() => {
                if let Some(parent) = destination.parent() {
                    layout::ensure_store_parent(paths, parent)?;
                }
                remove_path_if_present(&destination)?;
                fs::rename(&backup, &destination).with_context(|| {
                    format!("restoring the previous store to {}", destination.display())
                })?;
                if let Some(parent) = destination.parent() {
                    crate::util::sync_dir(parent)?;
                }
            }
            Ok(_) => bail!(
                "previous store backup is not a directory: {}",
                backup.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting {}", backup.display()))
            }
        }
        crate::util::sync_dir(&layout::stores(paths))?;
        return remove_publish_transaction(transaction);
    }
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
    crate::util::sync_dir(&layout::stores(paths))?;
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
        profile_synced: false,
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
    if record.committed {
        if record.profile_synced {
            remove_publish_transaction(transaction)
        } else {
            Ok(())
        }
    } else {
        rollback_publish(paths, transaction, &record)
    }
}

/// Reconciles transactions that committed the store publication but failed
/// before profile activation succeeded.
pub(crate) fn reconcile_pending_profile(
    paths: &Paths,
    lock: &crate::util::WriteLock,
) -> Result<()> {
    let stores = layout::stores(paths);
    let entries = match fs::read_dir(&stores) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", stores.display())),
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
        let Ok(record) = read_publish_journal(&transaction) else {
            continue;
        };
        if !record.committed || record.profile_synced {
            continue;
        }
        crate::profile::sync_after_store_change_with(
            paths,
            &[(record.name.clone(), record.id.clone())],
            lock,
        )?;
        mark_profile_synced(paths, &transaction, &record)?;
    }
    Ok(())
}
