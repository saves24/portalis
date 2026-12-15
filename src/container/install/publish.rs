use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::super::layout;
use super::entries::{
    active_command_launchers, archived_command_launchers, ensure_container_destination_absent,
    find_host_entry, logical_path, read_optional_entry, restore_entry,
};
use super::state::{inherited_permissions, preserve_container_state, write_config_baseline};
use super::Installed;
use crate::container::plan::ContainerPlan;
use crate::paths::Paths;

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

/// Writes the manifest, publishes the staging directory, and installs the
/// entry launcher.
pub(crate) fn publish_container(
    paths: &Paths,
    staging: &tempfile::TempDir,
    id: String,
    archive_sha256: String,
    plan: ContainerPlan,
    entry: Option<String>,
) -> Result<Installed> {
    let name = plan.metadata.name.clone();
    let version = plan.metadata.version.clone();
    let permissions = inherited_permissions(paths, &name);
    let host_entry = find_host_entry(&plan);
    let detected = crate::container::detect::inspect(&staging.path().join("root"), &plan);
    let mut active_commands = detected.commands.clone();
    if active_commands.is_empty() {
        if let Some(entry) = &entry {
            active_commands.push(entry.clone());
        }
    }
    layout::write_manifest_at_with_host(
        &staging.path().join("manifest.json"),
        &id,
        archive_sha256,
        entry.clone(),
        host_entry.clone(),
        &plan,
        permissions.clone(),
    )?;
    if let Err(error) =
        layout::record_runtime_capability(&staging.path().join("manifest.json"), detected)
    {
        crate::util::warn(format_args!(
            "runtime capability detection was not recorded: {error:#}"
        ));
    }
    let policy = permissions.policy()?;
    let payload = staging.path().join("root");
    fs::set_permissions(&payload, fs::Permissions::from_mode(0o755))
        .with_context(|| format!("setting permissions on {}", payload.display()))?;
    for name in ["manifest.json", "manifest.json.bak"] {
        let from = staging.path().join(name);
        if from.exists() {
            fs::rename(&from, payload.join(name))
                .with_context(|| format!("moving {}", from.display()))?;
        }
    }
    let directory = layout::directory_name(&name, &version, &id);
    let destination = layout::active_container_path(paths, &name, &directory);
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    ensure_container_destination_absent(&destination)?;

    if let Err(error) = write_config_baseline(paths, &name, &id, &payload) {
        crate::util::warn(format_args!("configuration baseline was not saved: {error:#}"));
    }
    let all_entries = layout::list_entries(paths)?;
    let existing: Vec<_> = all_entries
        .iter()
        .filter(|entry| !entry.archived && entry.manifest.plan.metadata.name == name)
        .cloned()
        .collect();
    if existing.len() > 1 {
        bail!("more than one active container for {name}; refusing to replace them");
    }
    let previous = existing.first().cloned();
    let archive = if let Some(previous) = &previous {
        let Some(previous_name) = previous.path.file_name() else {
            bail!("active container path has no directory name");
        };
        let archive = layout::archive_container_path(
            paths,
            &name,
            &previous_name.to_string_lossy(),
        );
        ensure_container_destination_absent(&archive)?;
        if let Some(parent) = archive.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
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
    let launcher_backups = launcher_backups_for(paths, &touched)?;
    let record = PublishJournal {
        committed: false,
        id: id.clone(),
        name: name.clone(),
        qualified: None,
        activate_bare: false,
        bare: None,
        bare_path: None,
        active_path: previous.as_ref().map(|entry| logical_path(paths, &entry.path)),
        archived_path: archive.as_ref().map(|path| logical_path(paths, path)),
        archived_id: previous.as_ref().map(|entry| entry.id.clone()),
        archived_qualified: None,
        archived_manifest: previous
            .as_ref()
            .map(|entry| fs::read(entry.path.join("manifest.json")))
            .transpose()
            .context("reading the previous container manifest")?,
        launcher_backups,
    };
    let transaction = create_publish_transaction(paths, &record)?;
    if let Some(previous) = previous.as_ref() {
        if let Err(error) = preserve_container_state(paths, previous, &payload) {
            return Err(fail_publish(paths, &transaction, &record, error));
        }
        let archive = archive.as_ref().expect("archive path for previous container");
        if let Err(error) = fs::rename(&previous.path, archive) {
            return Err(fail_publish(
                paths,
                &transaction,
                &record,
                anyhow::anyhow!("archiving {}: {error}", previous.path.display()),
            ));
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
    if let Err(error) = crate::util::sync_dir(&layout::containers(paths)) {
        return Err(fail_publish(paths, &transaction, &record, error.into()));
    }
    let runtime_available = crate::container::launcher::runtime_available();
    let forward = (|| -> Result<()> {
        if runtime_available {
            if let (Some(previous), Some(archive)) = (previous.as_ref(), archive.as_ref()) {
                if !archived_launchers.is_empty() || !archived_removals.is_empty() {
                    crate::container::host_integration::write_launchers(
                        paths,
                        &previous.id,
                        archive,
                        &previous.manifest.plan.metadata.name,
                        &archived_launchers,
                        &archived_removals,
                        &previous.manifest.permissions.policy()?,
                    )?;
                }
                crate::container::host_integration::release_launcher_ownership(
                    paths,
                    &previous.id,
                    &active_bare_paths,
                )?;
            }
            if !active_launchers.is_empty() {
                crate::container::host_integration::write_launchers(
                    paths,
                    &id,
                    &destination,
                    &name,
                    &active_launchers,
                    &[],
                    &policy,
                )?;
            }
        } else if !active_launchers.is_empty() {
            crate::util::warn(format_args!(
                "no container runtime is available; {} was published without runnable command launchers",
                layout::selector(&name, &id)
            ));
        }
        if let Some(previous) = previous.as_ref() {
            crate::container::host_integration::carry_runtime_views(paths, &previous.manifest, &id)?;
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

pub(super) fn create_publish_transaction(paths: &Paths, record: &PublishJournal) -> Result<PathBuf> {
    validate_publish_journal(record)?;
    use std::os::unix::fs::DirBuilderExt;
    let containers = layout::containers(paths);
    fs::create_dir_all(&containers)
        .with_context(|| format!("creating {}", containers.display()))?;
    for _ in 0..100 {
        let sequence = PUBLISH_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let transaction =
            containers.join(format!("{PUBLISH_PREFIX}{}-{sequence}", std::process::id()));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&transaction) {
            Ok(()) => {
                crate::util::sync_dir(&containers)?;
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
    bail!("could not allocate a unique container publication transaction directory")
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

/// Rewrites launcher bytes stored in an interrupted publication transaction.
pub(crate) fn rewrite_publish_references(
    paths: &Paths,
    old_root: &Path,
    new_root: &Path,
) -> Result<()> {
    let containers = layout::containers(paths);
    let entries = match fs::read_dir(&containers) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", containers.display()))
        }
    };
    let old = old_root.to_string_lossy();
    let new = new_root.to_string_lossy();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with(PUBLISH_PREFIX) {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            bail!(
                "container publication transaction is not a directory: {}",
                entry.path().display()
            );
        }
        let mut record = read_publish_journal(&entry.path())?;
        let mut changed = false;
        for bytes in [&mut record.qualified, &mut record.bare] {
            let Some(value) = bytes else {
                continue;
            };
            let text = String::from_utf8(value.clone())
                .with_context(|| format!("launcher in {} is not UTF-8", entry.path().display()))?;
            let rewritten = text.replace(&*old, &new);
            if rewritten != text {
                *value = rewritten.into_bytes();
                changed = true;
            }
        }
        if changed {
            write_publish_journal(&entry.path(), &record)?;
        }
    }
    Ok(())
}

fn validate_publish_journal(record: &PublishJournal) -> Result<()> {
    if !valid_publish_id(&record.id) {
        bail!(
            "invalid container id in publication journal: {:?}",
            record.id
        );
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
    for path in [&record.bare_path, &record.active_path, &record.archived_path]
        .into_iter()
        .flatten()
    {
        if !path.starts_with('/') || path.contains('\0') || path.contains('\n') {
            bail!("publication journal has an invalid path: {path:?}");
        }
    }
    for backup in &record.launcher_backups {
        if !backup.path.starts_with('/') || backup.path.contains('\0') || backup.path.contains('\n') {
            bail!("publication journal has an invalid launcher path: {:?}", backup.path);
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
    let destination = layout::directory(paths, &record.id);
    remove_path_if_present(&destination)?;
    if let (Some(active), Some(archived)) = (&record.active_path, &record.archived_path) {
        let active = paths.under_path(Path::new(active));
        let archived = paths.under_path(Path::new(archived));
        if let Some(parent) = active.parent() {
            fs::create_dir_all(parent)?;
        }
        if archived.exists() {
            fs::rename(&archived, &active)
                .with_context(|| format!("restoring active container {}", active.display()))?;
        }
    }
    crate::util::sync_dir(&layout::containers(paths))?;
    if let (Some(archived_id), Some(archived)) = (&record.archived_id, &record.archived_path) {
        let archived = paths.under_path(Path::new(archived));
        let qualified = layout::qualified_launcher(paths, &record.name, layout::short_id(archived_id));
        restore_entry(&qualified, record.archived_qualified.as_deref())?;
        if let Some(bytes) = &record.archived_manifest {
            let manifest: crate::container::layout::Manifest =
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
        restore_entry(&paths.under_path(Path::new(&backup.path)), backup.before.as_deref())?;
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
            "container publication failed: {cause:#}; rollback of {} failed: {rollback:#}",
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
            anyhow::anyhow!("committing container publication: {error:#}"),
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
    let directory = layout::containers(paths);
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
            "container publication transaction is not a directory: {}",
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
                "container publication transaction has no journal: {}; refusing automatic recovery",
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
        let _ = crate::container::remove::cleanup_launcher_temporaries(&qualified);
        if record.activate_bare {
            let _ = crate::container::remove::cleanup_launcher_temporaries(&layout::bare_launcher(
                paths,
                &record.name,
            ));
        }
        for backup in &record.launcher_backups {
            let _ = crate::container::remove::cleanup_launcher_temporaries(&paths.under_path(Path::new(&backup.path)));
        }
    }
    result
}
