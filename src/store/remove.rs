//! Removes persisted application stores selected by selector or `all`.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::layout::{self, StoreEntry};
use crate::paths::Paths;

const TRANSACTION_PREFIX: &str = ".remove-tx-";
const STAGING_PREFIX: &str = ".portalis-staging-";
const JOURNAL_NAME: &str = "journal.json";
const JOURNAL_TEMP: &str = "journal.json.tmp";
static TRANSACTION_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Serialize, Deserialize)]
struct RemovalJournal {
    committed: bool,
    entries: Vec<RemovalRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RemovalRecord {
    id: String,
    name: String,
    path: String,
    qualified: Option<Vec<u8>>,
    #[serde(default)]
    bare_path: Option<String>,
    removes_bare: bool,
    bare: Option<Vec<u8>>,
    #[serde(default)]
    launchers: Vec<RemovedLauncher>,
    #[serde(default)]
    host_integration: Vec<layout::HostIntegrationEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RemovedLauncher {
    path: String,
    body: Option<Vec<u8>>,
}

pub(crate) fn remove(paths: &Paths, selector: &str) -> Result<String> {
    let entry = layout::find_selector(paths, selector)?;
    let entries = layout::list_entries_strict(paths)?;
    validate_active_entry(paths, &entry.manifest.plan.metadata.name, &entries)?;
    let selector = layout::selector(&entry.manifest.plan.metadata.name, &entry.id);
    remove_entries(paths, &[entry])?;
    Ok(selector)
}

/// Removes every published store as one recoverable transaction.
pub(crate) fn remove_all(paths: &Paths) -> Result<Vec<String>> {
    let entries = layout::list_entries_strict(paths)?;
    let names: BTreeSet<_> = entries
        .iter()
        .map(|entry| entry.manifest.plan.metadata.name.clone())
        .collect();
    for name in names {
        validate_active_entry(paths, &name, &entries)?;
    }
    let selectors = entries
        .iter()
        .map(|entry| layout::selector(&entry.manifest.plan.metadata.name, &entry.id))
        .collect();
    remove_entries(paths, &entries)?;
    Ok(selectors)
}

pub(crate) fn validate_active_entry(
    paths: &Paths,
    name: &str,
    entries: &[StoreEntry],
) -> Result<Option<String>> {
    let active_id = layout::active_id(paths, name)?;
    if active_id.as_ref().is_some_and(|id| {
        !entries
            .iter()
            .any(|entry| entry.manifest.plan.metadata.name == name && &entry.id == id)
    }) {
        bail!(
            "the active launcher for {name} refers to a store that is not present; refusing removal"
        );
    }
    Ok(active_id)
}

fn read_bare_launcher(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => super::install::read_optional_entry(path),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", path.display())),
    }
}

fn diagnose_file_capabilities(entries: &[StoreEntry]) {
    for entry in entries {
        let name = &entry.manifest.plan.metadata.name;
        let version = &entry.manifest.plan.metadata.version;
        let label = format!("{name} {version} (store {})", entry.id);
        match crate::file_capability::scan_tree(&entry.path) {
            Ok(findings) => {
                for (path, state) in findings {
                    let relative = path.strip_prefix(&entry.path).unwrap_or(&path);
                    crate::util::warn(format_args!(
                        "file capability diagnostic for {label}: /{}: {}",
                        relative.display(),
                        state.description()
                    ));
                }
            }
            Err(error) => crate::util::warn(format_args!(
                "file capability check failed for {label}: {error:#}; removal will continue"
            )),
        }
    }
}

pub(crate) fn remove_entries(paths: &Paths, entries: &[StoreEntry]) -> Result<()> {
    diagnose_file_capabilities(entries);
    if entries.is_empty() {
        return Ok(());
    }

    let mut ids = BTreeSet::new();
    let removing: BTreeSet<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
    for other in layout::list_entries_strict(paths)? {
        if removing.contains(other.id.as_str()) {
            continue;
        }
        for layer in &other.manifest.dependency_layers {
            if removing.contains(layer.store_id.as_str()) {
                bail!(
                    "refusing to remove dependency layer store {}: referenced by {}",
                    layer.store_id,
                    layout::selector(&other.manifest.plan.metadata.name, &other.id)
                );
            }
        }
    }
    let mut active: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut records = Vec::with_capacity(entries.len());
    for entry in entries {
        let name = &entry.manifest.plan.metadata.name;
        if !valid_removal_id(&entry.id) {
            bail!("invalid store id for removal: {:?}", entry.id);
        }
        if !ids.insert(entry.id.clone()) {
            bail!("duplicate store in removal transaction: {}", entry.id);
        }
        if entry.path != layout::directory(paths, &entry.id) {
            bail!("store path does not match its id: {}", entry.path.display());
        }
        let metadata = fs::symlink_metadata(&entry.path)
            .with_context(|| format!("inspecting {}", entry.path.display()))?;
        if !metadata.file_type().is_dir() {
            bail!("store path is not a directory: {}", entry.path.display());
        }
        if !crate::recipe::valid_package_name(name) {
            bail!("invalid package name in store manifest: {name}");
        }
        let active_id = match active.get(name) {
            Some(id) => id.clone(),
            None => {
                let id = layout::active_id(paths, name)?;
                active.insert(name.clone(), id.clone());
                id
            }
        };
        let short = layout::short_id(&entry.id);
        let mut removed_launchers = Vec::new();
        let qualified = layout::qualified_launcher(paths, name, short);
        let bare = layout::launcher_path(paths, &entry.manifest);
        let bare_text = entry
            .manifest
            .host_entry
            .clone()
            .unwrap_or_else(|| format!("/usr/local/bin/{name}"));
        let mut removes_bare = false;
        let mut qualified_body = None;
        let mut bare_body = None;
        if !entry.manifest.commands.is_empty() {
            for target in layout::launcher_commands(&entry.manifest) {
                let Some(command) = layout::command_name(&target) else {
                    continue;
                };
                let qualified_path = layout::command_qualified_launcher(paths, &command, short);
                let body = super::install::read_optional_entry(&qualified_path)?;
                if body
                    .as_deref()
                    .is_some_and(|body| !super::install::is_portalis_launcher(body))
                {
                    bail!(
                        "refusing to remove {}; it is not a Portalis launcher",
                        qualified_path.display()
                    );
                }
                if body.is_some() {
                    let logical = if paths.root == Path::new("/") {
                        qualified_path.to_string_lossy().to_string()
                    } else {
                        format!(
                            "/{}",
                            qualified_path
                                .strip_prefix(&paths.root)
                                .unwrap_or(&qualified_path)
                                .to_string_lossy()
                        )
                    };
                    removed_launchers.push(RemovedLauncher {
                        path: logical,
                        body,
                    });
                }
                let bare_path = super::install::command_bare_path(
                    paths,
                    &entry.manifest.plan,
                    &target,
                    &command,
                );
                let bare_body = read_bare_launcher(&bare_path)?;
                let owned = bare_body
                    .as_deref()
                    .and_then(super::host_integration::launcher_owner_id)
                    .is_some_and(|owner| owner == entry.id);
                if owned {
                    let logical = super::install::logical_path(paths, &bare_path);
                    removed_launchers.push(RemovedLauncher {
                        path: logical,
                        body: bare_body,
                    });
                }
            }
        } else {
            let bare_body_all = read_bare_launcher(&bare)?;
            let marker = format!("# portalis-store-id={}", entry.id);
            let bare_is_portalis = bare_body_all
                .as_deref()
                .is_some_and(super::install::is_portalis_launcher);
            let bare_matches = bare_body_all
                .as_deref()
                .and_then(|body| std::str::from_utf8(body).ok())
                .is_some_and(|text| text.lines().any(|line| line == marker));
            removes_bare = (active_id.as_deref() == Some(entry.id.as_str()) && bare_is_portalis)
                || bare_matches;
            qualified_body = super::install::read_optional_entry(&qualified)?;
            if qualified_body
                .as_deref()
                .is_some_and(|body| !super::install::is_portalis_launcher(body))
            {
                bail!(
                    "refusing to remove {}; it is not a Portalis launcher",
                    qualified.display()
                );
            }
            bare_body = if removes_bare { bare_body_all } else { None };
            if bare_body
                .as_deref()
                .is_some_and(|body| !super::install::is_portalis_launcher(body))
            {
                bail!(
                    "refusing to remove {}; it is not a Portalis launcher",
                    bare.display()
                );
            }
        }
        records.push(RemovalRecord {
            id: entry.id.clone(),
            name: name.clone(),
            path: crate::store::install::logical_path(paths, &entry.path),
            qualified: qualified_body,
            bare_path: Some(bare_text),
            removes_bare,
            bare: bare_body,
            launchers: removed_launchers,
            host_integration: entry.manifest.host_integration.clone(),
        });
    }

    for entry in entries {
        if let Some(lifecycle) = entry.manifest.plan.package_lifecycle.first() {
            let work = tempfile::tempdir_in(paths.state_dir())
                .context("creating a removal script directory")?;
            let root = work.path().join("root");
            super::lifecycle::copy_store_root(&entry.path, &root)?;
            super::lifecycle::run_remove_lifecycle(paths, lifecycle, &root)?;
        }
    }
    let transaction = create_transaction_dir(paths)?;
    let mut journal = RemovalJournal {
        committed: false,
        entries: records,
    };
    if let Err(error) = write_journal(&transaction, &journal) {
        let cleanup = remove_empty_transaction(&transaction);
        return match cleanup {
            Ok(()) => Err(error),
            Err(cleanup) => Err(anyhow::anyhow!(
                "preparing store removal failed: {error:#}; cleaning transaction directory failed: {cleanup:#}"
            )),
        };
    }

    let result = (|| -> Result<()> {
        for record in &journal.entries {
            for launcher in &record.launchers {
                remove_file_if_present(&paths.under_path(Path::new(&launcher.path)))?;
            }
            if record.qualified.is_some() {
                let qualified =
                    layout::qualified_launcher(paths, &record.name, layout::short_id(&record.id));
                remove_file_if_present(&qualified)?;
            }
            if record.removes_bare {
                let bare = record
                    .bare_path
                    .as_deref()
                    .map(Path::new)
                    .map(|path| paths.under_path(path))
                    .unwrap_or_else(|| layout::bare_launcher(paths, &record.name));
                remove_file_if_present(&bare)?;
            }
        }
        for record in &journal.entries {
            let source = removal_record_path(paths, record)?;
            let staged = transaction.join(&record.id);
            fs::rename(&source, &staged)
                .with_context(|| format!("staging store removal {}", source.display()))?;
            crate::util::sync_dir(&layout::stores(paths))?;
            crate::util::sync_dir(&transaction)?;
        }
        crate::util::sync_dir(&layout::stores(paths))?;
        Ok(())
    })();

    if let Err(error) = result {
        if let Err(rollback) = rollback_transaction(paths, &transaction, &journal) {
            return Err(anyhow::anyhow!(
                "store removal failed: {error:#}; rollback is incomplete: {rollback:#}; recovery will retry on the next command"
            ));
        }
        return Err(error);
    }

    journal.committed = true;
    write_journal(&transaction, &journal)
        .context("committing store removal; recovery will reconcile the persisted journal")?;
    cleanup_committed_removal(paths, &transaction, &journal).with_context(|| {
        "store removal committed, but finalizing cleanup failed; recovery will retry"
    })?;
    if let Err(error) = super::cas::gc(paths) {
        crate::util::warn(format_args!("CAS entries were not reclaimed: {error:#}"));
        bail!("store removal completed, but cleanup is incomplete: CAS reclamation: {error:#}");
    }
    crate::group::sync_after_store_change(paths);
    Ok(())
}

/// Restores or finishes any transaction interrupted by a process or system failure.
pub(crate) fn recover_pending(paths: &Paths) -> Result<()> {
    crate::store::switch::recover_pending(paths)?;
    let directory = layout::stores(paths);
    let mut transactions = Vec::new();
    let mut staging = Vec::new();
    let mut stores = Vec::new();
    match fs::read_dir(&directory) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if name.starts_with(TRANSACTION_PREFIX) {
                    transactions.push(entry.path());
                } else if name.starts_with(STAGING_PREFIX) || name.starts_with(".tmp") {
                    staging.push(entry.path());
                } else if !name.starts_with('.') {
                    stores.push(entry.path());
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", directory.display()))
        }
    }
    transactions.sort();
    for transaction in transactions {
        recover_transaction(paths, &transaction)?;
    }
    super::install::recover_publish(paths)?;
    staging.sort();
    for staging in staging {
        remove_stale_staging(&staging)?;
    }
    stores.sort();
    for store in stores {
        cleanup_store_temporaries(&store)?;
    }
    let archive_stores = layout::archive_stores(paths);
    let archived_entries = match fs::read_dir(&archive_stores) {
        Ok(entries) => Some(entries),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", archive_stores.display()))
        }
    };
    if let Some(entries) = archived_entries {
        let mut archived = Vec::new();
        for entry in entries {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !name.starts_with('.') {
                archived.push(entry.path());
            }
        }
        archived.sort();
        for group in archived {
            cleanup_store_temporaries(&group)?;
        }
    }
    if let Ok(entries) = layout::list_entries(paths) {
        let mut launchers = BTreeSet::new();
        for entry in entries {
            let name = &entry.manifest.plan.metadata.name;
            launchers.insert(layout::launcher_path(paths, &entry.manifest));
            launchers.insert(layout::qualified_launcher(
                paths,
                name,
                layout::short_id(&entry.id),
            ));
            for target in layout::launcher_commands(&entry.manifest) {
                if let Some(command) = layout::command_name(&target) {
                    launchers.insert(layout::command_qualified_launcher(
                        paths,
                        &command,
                        layout::short_id(&entry.id),
                    ));
                    launchers.insert(super::install::command_bare_path(
                        paths,
                        &entry.manifest.plan,
                        &target,
                        &command,
                    ));
                }
            }
        }
        for launcher in launchers {
            cleanup_launcher_temporaries(&launcher)?;
        }
    }
    super::cas::cleanup_temporaries(&layout::cas(paths))?;
    crate::util::cleanup_private_dirs();
    Ok(())
}

fn remove_stale_staging(path: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("inspecting {}", path.display())),
    };
    if !metadata.file_type().is_dir() {
        return Ok(());
    }
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

fn cleanup_store_temporaries(group: &Path) -> Result<()> {
    cleanup_manifest_temporaries(group)?;
    let entries = match fs::read_dir(group) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            crate::util::warn(format_args!(
                "store group {} could not be inspected ({error}); skipping temporary cleanup",
                group.display()
            ));
            return Ok(());
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", group.display())),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting {}", path.display()))
            }
        };
        if metadata.file_type().is_dir() {
            cleanup_manifest_temporaries(&path)?;
        }
    }
    Ok(())
}

fn cleanup_manifest_temporaries(directory: &Path) -> Result<()> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            crate::util::warn(format_args!(
                "store directory {} could not be inspected ({error}); skipping temporary cleanup",
                directory.display()
            ));
            return Ok(());
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", directory.display()))
        }
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting {}", path.display()))
            }
        };
        if !metadata.file_type().is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(pid) = name
            .strip_prefix("manifest.json.")
            .or_else(|| name.strip_prefix(".manifest.json."))
            .and_then(|name| name.strip_suffix(".tmp"))
        else {
            continue;
        };
        let pid = pid.strip_prefix("bak.").unwrap_or(pid);
        if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("removing {}", path.display()))
            }
        }
    }
    Ok(())
}

pub(crate) fn cleanup_launcher_temporaries(launcher: &Path) -> Result<()> {
    let Some(parent) = launcher.parent() else {
        return Ok(());
    };
    let Some(stem) = launcher.file_name().and_then(|name| name.to_str()) else {
        return Ok(());
    };
    let prefix = format!("{stem}.");
    let entries = match fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", parent.display())),
    };
    for entry in entries {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some(suffix) = name.strip_prefix(&prefix) else {
            continue;
        };
        let Some(pid) = suffix
            .strip_suffix(".tmp")
            .or_else(|| suffix.strip_suffix(".rollback"))
        else {
            continue;
        };
        if pid.is_empty() || !pid.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let path = entry.path();
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting {}", path.display()))
            }
        };
        if metadata.file_type().is_file() {
            fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
        }
    }
    Ok(())
}

fn recover_transaction(paths: &Paths, transaction: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(transaction)
        .with_context(|| format!("inspecting {}", transaction.display()))?;
    if !metadata.file_type().is_dir() {
        bail!(
            "store removal transaction is not a directory: {}",
            transaction.display()
        );
    }
    let journal_path = transaction.join(JOURNAL_NAME);
    let journal = match read_journal(transaction) {
        Ok(journal) => journal,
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
                return remove_empty_transaction(transaction);
            }
            if contents.len() == 1 && contents[0].to_str() == Some(JOURNAL_TEMP) {
                fs::remove_file(transaction.join(JOURNAL_TEMP))?;
                return remove_empty_transaction(transaction);
            }
            bail!(
                "store removal transaction has no journal: {}; refusing automatic recovery",
                transaction.display()
            );
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", journal_path.display()))
        }
    };
    validate_journal(&journal)?;
    if journal.committed {
        cleanup_committed_removal(paths, transaction, &journal)
    } else {
        rollback_transaction(paths, transaction, &journal)
    }
}

fn validate_journal(journal: &RemovalJournal) -> Result<()> {
    let mut ids = BTreeSet::new();
    for record in &journal.entries {
        if !crate::recipe::valid_package_name(&record.name)
            || !valid_removal_id(&record.id)
            || !ids.insert(&record.id)
            || (!record.removes_bare && record.bare.is_some())
        {
            bail!("invalid store removal journal entry");
        }
        for launcher in &record.launchers {
            if !launcher.path.starts_with('/')
                || launcher.path.contains('\0')
                || launcher.path.contains('\n')
            {
                bail!("invalid launcher path in store removal journal");
            }
        }
        for entry in &record.host_integration {
            super::host_integration::validate_entry_path(&entry.path)
                .context("invalid host integration path in store removal journal")?;
        }
        validate_removal_logical_path(&record.path)?;
    }
    Ok(())
}

fn removal_record_path(paths: &Paths, record: &RemovalRecord) -> Result<PathBuf> {
    let path = validate_removal_logical_path(&record.path)?;
    Ok(paths.under_path(&path))
}

fn validate_removal_logical_path(value: &str) -> Result<PathBuf> {
    if value.is_empty()
        || value.contains('\0')
        || value.contains('\n')
        || value.chars().any(char::is_control)
        || value.contains("//")
        || value.ends_with('/')
    {
        bail!("invalid store path in removal journal");
    }
    if value.split('/').any(|part| part == "." || part == "..") {
        bail!("invalid store path in removal journal");
    }
    let path = Path::new(value);
    if !path.is_absolute() {
        bail!("invalid store path in removal journal");
    }
    let roots = [
        Path::new(crate::paths::STORES_DIR),
        Path::new(crate::paths::ARCHIVE_STORES_DIR),
    ];
    let Some(relative) = roots.iter().find_map(|root| path.strip_prefix(root).ok()) else {
        bail!("store path is outside the Portalis store directories");
    };
    let components: Vec<_> = relative.components().collect();
    if components.len() != 2 {
        bail!("store path must name a store version directory");
    }
    for component in components {
        match component {
            std::path::Component::Normal(name)
                if !name.is_empty() && name != "." && name != ".." => {}
            _ => bail!("invalid store path in removal journal"),
        }
    }
    Ok(path.to_path_buf())
}

fn valid_removal_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && !id.starts_with('.')
        && id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
}

fn restore_parent(destination: &Path) -> Result<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| anyhow::anyhow!("store path has no parent: {}", destination.display()))?;
    super::root::ensure_directory_tree(parent)?;
    let metadata =
        fs::symlink_metadata(parent).with_context(|| format!("inspecting {}", parent.display()))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        bail!("store parent is not a directory: {}", parent.display());
    }
    Ok(())
}

fn rollback_transaction(paths: &Paths, transaction: &Path, journal: &RemovalJournal) -> Result<()> {
    let mut rollback_errors = Vec::new();
    for record in journal.entries.iter().rev() {
        let destination = match removal_record_path(paths, record) {
            Ok(path) => path,
            Err(error) => {
                rollback_errors.push(format!("restoring store {}: {error:#}", record.id));
                continue;
            }
        };
        let staged = transaction.join(&record.id);
        match fs::symlink_metadata(&staged) {
            Ok(metadata) if metadata.file_type().is_dir() => {
                let destination_absent = match restore_parent(&destination) {
                    Ok(()) => match fs::symlink_metadata(&destination) {
                        Ok(_) => {
                            rollback_errors.push(format!(
                                "cannot restore staged store {} because {} already exists",
                                record.id,
                                destination.display()
                            ));
                            false
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
                        Err(error) => {
                            rollback_errors
                                .push(format!("inspecting {}: {error}", destination.display()));
                            false
                        }
                    },
                    Err(error) => {
                        rollback_errors.push(format!("restoring store {}: {error:#}", record.id));
                        false
                    }
                };
                if destination_absent {
                    if let Err(error) = fs::rename(&staged, &destination) {
                        rollback_errors.push(format!(
                            "restoring store {}: {error}",
                            destination.display()
                        ));
                    }
                }
            }
            Ok(_) => {
                rollback_errors.push(format!(
                    "staged store {} is not a directory; refusing to restore it",
                    record.id
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match fs::symlink_metadata(&destination) {
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        rollback_errors.push(format!(
                            "store {} is missing from both its published and transaction paths",
                            record.id
                        ));
                    }
                    Err(error) => {
                        rollback_errors
                            .push(format!("inspecting {}: {error}", destination.display()));
                    }
                }
            }
            Err(error) => rollback_errors.push(format!("inspecting {}: {error}", staged.display())),
        }
    }
    if let Err(error) = crate::util::sync_dir(&layout::stores(paths)) {
        rollback_errors.push(format!(
            "syncing {}: {error}",
            layout::stores(paths).display()
        ));
    }

    for record in journal.entries.iter().rev() {
        if record.qualified.is_some() {
            let qualified =
                layout::qualified_launcher(paths, &record.name, layout::short_id(&record.id));
            if let Err(error) =
                super::install::restore_entry(&qualified, record.qualified.as_deref())
            {
                rollback_errors.push(format!("restoring {}: {error:#}", qualified.display()));
            }
        }
        if record.removes_bare {
            let bare = record
                .bare_path
                .as_deref()
                .map(Path::new)
                .map(|path| paths.under_path(path))
                .unwrap_or_else(|| layout::bare_launcher(paths, &record.name));
            if let Err(error) = super::install::restore_entry(&bare, record.bare.as_deref()) {
                rollback_errors.push(format!("restoring {}: {error:#}", bare.display()));
            }
        }
    }
    for record in journal.entries.iter().rev() {
        for launcher in record.launchers.iter().rev() {
            let actual = paths.under_path(Path::new(&launcher.path));
            if let Err(error) = super::install::restore_entry(&actual, launcher.body.as_deref()) {
                rollback_errors.push(format!("restoring {}: {error:#}", actual.display()));
            }
        }
    }
    if !rollback_errors.is_empty() {
        bail!(
            "store removal rollback was incomplete: {}",
            rollback_errors.join("; ")
        );
    }
    remove_journal_and_transaction(transaction)
}

fn cleanup_committed_removal(
    paths: &Paths,
    transaction: &Path,
    journal: &RemovalJournal,
) -> Result<()> {
    let mut failures = Vec::new();
    for record in &journal.entries {
        let owner = layout::selector(&record.name, &record.id);
        let root = match removal_record_path(paths, record) {
            Ok(root) => root,
            Err(error) => {
                failures.push(format!("{owner}: locating store root: {error:#}"));
                continue;
            }
        };
        if let Err(error) = super::host_integration::release_host_integration(
            paths,
            &root,
            &record.name,
            &record.host_integration,
        ) {
            failures.push(format!("{owner}: host integration cleanup: {error:#}"));
        }
        if let Err(error) = super::accounts::release_store_accounts(paths, &record.id) {
            failures.push(format!("{owner}: service account cleanup: {error:#}"));
        }
    }
    if !failures.is_empty() {
        bail!(
            "host integration cleanup is incomplete: {}",
            failures.join("; ")
        );
    }
    cleanup_committed_transaction(paths, transaction, journal)
}

fn cleanup_committed_transaction(
    paths: &Paths,
    transaction: &Path,
    journal: &RemovalJournal,
) -> Result<()> {
    for record in &journal.entries {
        let staged = transaction.join(&record.id);
        match fs::remove_dir_all(&staged) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "store removal committed, but cleaning {} failed; recovery will retry",
                        staged.display()
                    )
                })
            }
        }
    }
    crate::util::sync_dir(&layout::stores(paths))?;
    remove_journal_and_transaction(transaction)
}

fn create_transaction_dir(paths: &Paths) -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;

    let stores = layout::stores(paths);
    fs::create_dir_all(&stores).with_context(|| format!("creating {}", stores.display()))?;
    for _ in 0..100 {
        let sequence = TRANSACTION_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let transaction = stores.join(format!(
            "{TRANSACTION_PREFIX}{}-{sequence}",
            std::process::id()
        ));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&transaction) {
            Ok(()) => {
                crate::util::sync_dir(&stores)?;
                return Ok(transaction);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("creating {}", transaction.display()))
            }
        }
    }
    bail!("could not allocate a unique store removal transaction directory")
}

fn write_journal(transaction: &Path, journal: &RemovalJournal) -> Result<()> {
    let journal_path = transaction.join(JOURNAL_NAME);
    let temporary = transaction.join(JOURNAL_TEMP);
    let body = serde_json::to_vec(journal).context("serializing store removal journal")?;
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

fn read_journal(transaction: &Path) -> Result<RemovalJournal> {
    let path = transaction.join(JOURNAL_NAME);
    let body = crate::util::read_regular_nofollow(&path)?;
    serde_json::from_slice(&body).with_context(|| format!("parsing {}", path.display()))
}

fn remove_journal_and_transaction(transaction: &Path) -> Result<()> {
    let journal = transaction.join(JOURNAL_NAME);
    remove_file_if_present(&journal)?;
    remove_file_if_present(&transaction.join(JOURNAL_TEMP))?;
    crate::util::sync_dir(transaction)?;
    remove_empty_transaction(transaction)
}

fn remove_empty_transaction(transaction: &Path) -> Result<()> {
    match fs::remove_dir(transaction) {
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

fn remove_file_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

#[cfg(test)]
mod tests;
