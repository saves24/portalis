//! Persists a built container under the state directory.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::build;
use super::cas::CasStore;
use super::deb;
use super::host::HostIndex;
use super::layout;
use super::payload;
use super::permission_data::PermissionSet;
use super::plan::{self, ContainerPlan, PackageMetadata, PlanEntryKind, PlanEntryOrigin};
use super::policy::Policy;
use super::root;
use crate::paths::Paths;

pub(crate) struct Installed {
    pub(crate) id: String,
    pub(crate) plan: ContainerPlan,
    pub(crate) entry: Option<String>,
    pub(crate) runtime_available: bool,
}

/// Reads the package identity without publishing a container.
pub(crate) fn archive_metadata(archive: &Path) -> Result<PackageMetadata> {
    if crate::container::deb::is_deb(archive) {
        return crate::container::deb::read_metadata(archive);
    }
    if crate::container::arch::is_arch(archive) {
        return crate::container::arch::read_metadata(archive);
    }
    if crate::container::apk::is_apk(archive) {
        return crate::container::apk::read_metadata(archive);
    }
    if crate::container::rpm::is_rpm(archive) {
        return crate::container::rpm::read_metadata(archive);
    }
    bail!("not a recognized container archive: {}", archive.display())
}

pub(crate) fn install(
    paths: &Paths,
    archive: &Path,
    archive_sha256: &str,
    host: &dyn HostIndex,
    optional: &[String],
) -> Result<Installed> {
    let input = crate::distro::copy_package(archive, "package.deb", false)?;
    let archive = input.archive.as_path();
    crate::util::set_limits(crate::util::default_limits(&paths.state_dir()));
    let archive_sha256 = archive_sha256.to_string();
    let metadata = deb::read_metadata(archive)?;
    let id = layout::container_id(&metadata.name, &metadata.version, &archive_sha256);
    std::fs::create_dir_all(layout::containers(paths))
        .with_context(|| format!("creating {}", layout::containers(paths).display()))?;
    let staging = tempfile::TempDir::new_in(layout::containers(paths))
        .with_context(|| "creating a container staging directory")?;
    let cas = CasStore::new(layout::cas(paths));
    let plan = build::build(archive, host, &cas, &staging.path().join("root"), optional)?;
    let entry = find_entry(&plan);
    let installed = publish_container(paths, &staging, id, archive_sha256, plan, entry)?;
    gc_cas(paths);
    Ok(installed)
}

fn gc_cas(paths: &Paths) {
    if let Err(error) = super::cas::gc(paths) {
        crate::util::warn(format_args!("CAS entries were not reclaimed: {error:#}"));
    }
}

/// Persisted launcher publication transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LauncherBackup {
    path: String,
    before: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PublishJournal {
    committed: bool,
    id: String,
    name: String,
    qualified: Option<Vec<u8>>,
    activate_bare: bool,
    bare: Option<Vec<u8>>,
    #[serde(default)]
    bare_path: Option<String>,
    #[serde(default)]
    active_path: Option<String>,
    #[serde(default)]
    archived_path: Option<String>,
    #[serde(default)]
    archived_id: Option<String>,
    #[serde(default)]
    archived_qualified: Option<Vec<u8>>,
    #[serde(default)]
    archived_manifest: Option<Vec<u8>>,
    #[serde(default)]
    launcher_backups: Vec<LauncherBackup>,
}

const PUBLISH_PREFIX: &str = ".publish-tx-";
const PUBLISH_JOURNAL: &str = "journal.json";
const PUBLISH_JOURNAL_TEMP: &str = "journal.json.tmp";
static PUBLISH_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn inherited_permissions(paths: &Paths, name: &str) -> PermissionSet {
    let Ok(Some(id)) = layout::active_id(paths, name) else {
        return PermissionSet::default();
    };
    layout::read_manifest(paths, &id)
        .map(|manifest| manifest.permissions)
        .unwrap_or_default()
}

pub(crate) fn logical_path(paths: &Paths, path: &Path) -> String {
    if paths.root == Path::new("/") {
        return path.to_string_lossy().to_string();
    }
    let relative = path.strip_prefix(&paths.root).unwrap_or(path);
    format!("/{}", relative.to_string_lossy())
}

pub(crate) fn command_bare_path(
    paths: &Paths,
    plan: &ContainerPlan,
    target: &str,
    command: &str,
) -> PathBuf {
    plan.entries
        .iter()
        .find(|entry| entry.target == target)
        .and_then(|entry| entry.host_path.as_deref())
        .and_then(|path| super::host_integration::validate_entry_path(path).ok())
        .map(|path| paths.under_path(Path::new(&path)))
        .unwrap_or_else(|| layout::command_bare_launcher(paths, command))
}

pub(crate) fn active_command_launchers(
    paths: &Paths,
    plan: &ContainerPlan,
    name: &str,
    id: &str,
    commands: &[String],
    entries: &[layout::ContainerEntry],
) -> Result<Vec<super::host_integration::LauncherSpec>> {
    let mut specs = Vec::new();
    for target in commands {
        let Some(command) = layout::command_name(target) else {
            crate::util::warn(format_args!(
                "skipping command without a valid host launcher name: {target}"
            ));
            continue;
        };
        let qualified = layout::command_qualified_launcher(paths, &command, layout::short_id(id));
        if fs::symlink_metadata(&qualified).is_ok()
            && !super::host_integration::is_portalis_launcher_body(&qualified)
        {
            bail!(
                "refusing to replace {}; it is not a Portalis launcher",
                qualified.display()
            );
        }
        let bare = command_bare_path(paths, plan, target, &command);
        let conflict = super::host_integration::bare_launcher_conflict(
            paths, &command, name, id, entries,
        )?;
        if conflict {
            crate::util::warn(format_args!(
                "host command {command} is occupied; use the qualified launcher {}",
                qualified.display()
            ));
        }
        specs.push(super::host_integration::LauncherSpec {
            qualified,
            bare: Some(bare),
            target: target.clone(),
            activate_bare: !conflict,
        });
    }
    Ok(specs)
}

pub(crate) fn archived_command_launchers(
    paths: &Paths,
    previous: &layout::ContainerEntry,
    new_bare_paths: &[PathBuf],
) -> Result<(
    Vec<super::host_integration::LauncherSpec>,
    Vec<PathBuf>,
    Vec<PathBuf>,
)> {
    let name = &previous.manifest.plan.metadata.name;
    let short = layout::short_id(&previous.id);
    let mut specs = Vec::new();
    let mut bare_paths = Vec::new();
    if !previous.manifest.commands.is_empty() {
        for target in layout::launcher_commands(&previous.manifest) {
            let Some(command) = layout::command_name(&target) else {
                continue;
            };
            let bare = command_bare_path(paths, &previous.manifest.plan, &target, &command);
            specs.push(super::host_integration::LauncherSpec {
                qualified: layout::command_qualified_launcher(paths, &command, short),
                bare: None,
                target,
                activate_bare: false,
            });
            bare_paths.push(bare);
        }
    } else if let Some(target) = previous.manifest.entry.clone() {
        specs.push(super::host_integration::LauncherSpec {
            qualified: layout::qualified_launcher(paths, name, short),
            bare: None,
            target,
            activate_bare: false,
        });
        bare_paths.push(layout::launcher_path(paths, &previous.manifest));
    }
    let mut removals = Vec::new();
    for bare in bare_paths {
        if new_bare_paths.iter().any(|path| path == &bare) {
            continue;
        }
        let Ok(body) = read_optional_entry(&bare) else {
            continue;
        };
        let Some(body) = body else {
            continue;
        };
        if !is_portalis_launcher(&body) {
            continue;
        }
        let owned = super::host_integration::launcher_owner_id(&body)
            .is_some_and(|owner| owner == previous.id);
        if owned {
            removals.push(bare);
        }
    }
    let mut touched: Vec<PathBuf> = specs.iter().map(|spec| spec.qualified.clone()).collect();
    touched.extend(removals.iter().cloned());
    Ok((specs, removals, touched))
}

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
    let detected = super::detect::inspect(&staging.path().join("root"), &plan);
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
    let runtime_available = super::launcher::runtime_available();
    let forward = (|| -> Result<()> {
        if runtime_available {
            if let (Some(previous), Some(archive)) = (previous.as_ref(), archive.as_ref()) {
                if !archived_launchers.is_empty() || !archived_removals.is_empty() {
                    super::host_integration::write_launchers(
                        paths,
                        &previous.id,
                        archive,
                        &previous.manifest.plan.metadata.name,
                        &archived_launchers,
                        &archived_removals,
                        &previous.manifest.permissions.policy()?,
                    )?;
                }
                super::host_integration::release_launcher_ownership(
                    paths,
                    &previous.id,
                    &active_bare_paths,
                )?;
            }
            if !active_launchers.is_empty() {
                super::host_integration::write_launchers(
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
            super::host_integration::carry_runtime_views(paths, &previous.manifest, &id)?;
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

fn create_publish_transaction(paths: &Paths, record: &PublishJournal) -> Result<PathBuf> {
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
            let manifest: super::layout::Manifest =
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

pub(crate) fn preserve_container_state(
    paths: &Paths,
    previous: &super::layout::ContainerEntry,
    next: &Path,
) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    let etc = previous.path.join("etc");
    if etc.is_dir() {
        let baseline = paths
            .archive_configs()
            .join(&previous.manifest.plan.metadata.name)
            .join(&previous.id)
            .join("etc");
        merge_tree(
            &etc,
            &next.join("etc"),
            Path::new("etc"),
            Some(&baseline),
            &mut warnings,
        )?;
    }
    let var = previous.path.join("var");
    if var.is_dir() {
        copy_tree_over(&var, &next.join("var"))?;
    }
    Ok(warnings)
}

/// Saves the package-default configuration of a published container.
pub(crate) fn write_config_baseline(
    paths: &Paths,
    name: &str,
    id: &str,
    root: &Path,
) -> Result<()> {
    let etc = root.join("etc");
    if !etc.is_dir() {
        return Ok(());
    }
    let target = paths.archive_configs().join(name).join(id).join("etc");
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    if target.exists() {
        fs::remove_dir_all(&target)?;
    }
    copy_tree_over(&etc, &target)
}

fn merge_tree(
    source: &Path,
    target: &Path,
    relative: &Path,
    baseline: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = fs::symlink_metadata(source)?;
    let baseline_path = baseline.map(|baseline| {
        baseline.join(relative.strip_prefix("etc").unwrap_or(relative))
    });
    if meta.file_type().is_symlink() {
        let source_link = fs::read_link(source)?;
        let unchanged = baseline_path
            .as_deref()
            .and_then(|path| fs::read_link(path).ok())
            .is_some_and(|link| link == source_link);
        if fs::symlink_metadata(target).is_ok() {
            if unchanged {
                return Ok(());
            }
            warnings.push(format!(
                "configuration {} retains the old version over the new default",
                relative.display()
            ));
            fs::remove_file(target)?;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(source_link, target)?;
        return Ok(());
    }
    if meta.is_dir() {
        if fs::symlink_metadata(target).is_ok() && !target.is_dir() {
            warnings.push(format!(
                "configuration {} is a directory in the old container but not the new one; kept the new default",
                relative.display()
            ));
            return Ok(());
        }
        fs::create_dir_all(target)?;
        if !target.exists() {
            fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        }
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            merge_tree(
                &entry.path(),
                &target.join(entry.file_name()),
                &relative.join(entry.file_name()),
                baseline,
                warnings,
            )?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Ok(());
    }
    if !target.exists() {
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(source, target)?;
        fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        return Ok(());
    }
    let current = fs::read(source)?;
    let unchanged = baseline_path
        .as_deref()
        .and_then(|path| fs::read(path).ok())
        .is_some_and(|old| old == current);
    if unchanged {
        return Ok(());
    }
    warnings.push(format!(
        "configuration {} was kept from the old container over the new default",
        relative.display()
    ));
    fs::copy(source, target)?;
    fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
    Ok(())
}

fn copy_tree_over(source: &Path, target: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = fs::symlink_metadata(source)?;
    if meta.file_type().is_symlink() {
        let link = fs::read_link(source)?;
        if fs::symlink_metadata(target).is_ok() {
            fs::remove_file(target)?;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(link, target)?;
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(target)?;
        fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            copy_tree_over(&entry.path(), &target.join(entry.file_name()))?;
        }
        return Ok(());
    }
    if !meta.is_file() {
        return Ok(());
    }
    if fs::symlink_metadata(target).is_ok() {
        fs::remove_file(target)?;
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(source, target)?;
    fs::set_permissions(target, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
    Ok(())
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
        let _ = super::remove::cleanup_launcher_temporaries(&qualified);
        if record.activate_bare {
            let _ = super::remove::cleanup_launcher_temporaries(&layout::bare_launcher(
                paths,
                &record.name,
            ));
        }
        for backup in &record.launcher_backups {
            let _ = super::remove::cleanup_launcher_temporaries(&paths.under_path(Path::new(&backup.path)));
        }
    }
    result
}

pub(crate) fn finish_plan(
    paths: &Paths,
    metadata: &PackageMetadata,
    archive_sha256: String,
    host: &dyn HostIndex,
    payload_root: &Path,
    add_links: impl FnOnce(&mut ContainerPlan) -> Result<()>,
) -> Result<Installed> {
    let id = layout::container_id(&metadata.name, &metadata.version, &archive_sha256);
    std::fs::create_dir_all(layout::containers(paths))
        .with_context(|| format!("creating {}", layout::containers(paths).display()))?;
    let staging = tempfile::TempDir::new_in(layout::containers(paths))
        .with_context(|| "creating a container staging directory")?;
    let cas = CasStore::new(layout::cas(paths));
    let mut plan = plan::build_plan(metadata, host, &cas)?;
    if !plan.is_complete() {
        let missing = plan
            .missing
            .iter()
            .map(|item| format!("{} (required by {})", item.package, item.required_by))
            .collect::<Vec<_>>()
            .join(", ");
        bail!("missing host dependencies: {missing}");
    }
    let roots = payload::add_payload_root(&mut plan, payload_root, &cas)?;
    let missing = plan.retain_elf_closure(&roots, &[])?;
    if !missing.is_empty() {
        bail!("missing shared libraries: {}", missing.join(", "));
    }
    plan.unify_commands()?;
    add_links(&mut plan)?;
    root::assemble(&plan, &cas, &staging.path().join("root"))?;
    let entry = find_entry(&plan);
    let installed = publish_container(paths, &staging, id, archive_sha256, plan, entry)?;
    gc_cas(paths);
    Ok(installed)
}

pub(crate) fn ensure_container_destination_absent(destination: &Path) -> Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(_) => bail!("container already exists: {}", destination.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", destination.display())),
    }
}

pub(crate) fn find_entry(plan: &ContainerPlan) -> Option<String> {
    let mut candidates: Vec<String> = Vec::new();
    for entry in &plan.entries {
        if entry.origin != PlanEntryOrigin::Package
            || !matches!(
                entry.kind,
                PlanEntryKind::File { .. } | PlanEntryKind::Symlink { .. }
            )
            || entry.mode & 0o111 == 0
        {
            continue;
        }
        if !(entry.target.starts_with("/usr/bin/")
            || entry.target.starts_with("/bin/")
            || entry.target.starts_with("/usr/local/bin/"))
        {
            continue;
        }
        let Some(name) = Path::new(&entry.target).file_name() else {
            continue;
        };
        if name.to_string_lossy() == plan.metadata.name {
            return Some(entry.target.clone());
        }
        candidates.push(entry.target.clone());
    }
    // Accept an automatic entry only when exactly one executable candidate exists.
    if candidates.len() == 1 {
        candidates.pop()
    } else {
        None
    }
}

pub(crate) fn find_host_entry(plan: &ContainerPlan) -> Option<String> {
    let target = find_entry(plan)?;
    plan.entries
        .iter()
        .find(|entry| entry.target == target)
        .and_then(|entry| entry.host_path.clone())
}

fn ensure_portalis_entry(entry: &Path) -> Result<()> {
    if let Some(body) = read_optional_entry(entry)? {
        if !is_portalis_launcher(&body) {
            bail!(
                "refusing to replace {}; it is not a Portalis launcher",
                entry.display()
            );
        }
    }
    Ok(())
}

pub(crate) fn write_entry_with_policy(
    entry: &Path,
    name: &str,
    root: &Path,
    target: &str,
    policy: &Policy,
) -> Result<()> {
    ensure_portalis_entry(entry)?;
    let Some(parent) = entry.parent() else {
        bail!("entry path has no parent: {}", entry.display());
    };
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let container = match super::layout::read_manifest_file(&root.join("manifest.json")) {
        Ok(manifest) => manifest.id,
        Err(_) => root
            .parent()
            .and_then(Path::file_name)
            .and_then(|id| id.to_str())
            .ok_or_else(|| anyhow::anyhow!("container root has no UTF-8 id: {}", root.display()))?
            .to_string(),
    };
    let body = crate::container::launcher::script(&container, name, root, target, policy)?;
    let temporary = entry.with_extension(format!("{}.tmp", std::process::id()));
    let mut created = false;
    let result = (|| -> Result<()> {
        let mut file = crate::util::create_private(&temporary)?;
        created = true;
        use std::io::Write;
        file.write_all(body.as_bytes())
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("flushing {}", temporary.display()))?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))
            .with_context(|| format!("setting permissions on {}", temporary.display()))?;
        fs::rename(&temporary, entry).with_context(|| format!("publishing {}", entry.display()))?;
        crate::util::sync_dir(parent).with_context(|| format!("syncing {}", parent.display()))?;
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub(crate) fn is_portalis_launcher(body: &[u8]) -> bool {
    let marker = b"# portalis-container-id=";
    body.split(|byte| *byte == b'\n')
        .any(|line| line.starts_with(marker))
        || body.starts_with(b"#!/bin/sh\n# moirse launcher for ")
}

pub(crate) fn read_optional_entry(entry: &Path) -> Result<Option<Vec<u8>>> {
    match crate::util::read_regular_nofollow(entry) {
        Ok(body) => Ok(Some(body)),
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            Ok(None)
        }
        Err(error) => Err(error).with_context(|| format!("reading {}", entry.display())),
    }
}

pub(crate) fn restore_entry(entry: &Path, content: Option<&[u8]>) -> Result<()> {
    ensure_portalis_entry(entry)?;
    match content {
        Some(content) => {
            let parent = entry
                .parent()
                .ok_or_else(|| anyhow::anyhow!("entry path has no parent: {}", entry.display()))?;
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
            let temporary = entry.with_extension(format!("{}.rollback", std::process::id()));
            let mut created = false;
            let result = (|| -> Result<()> {
                let mut file = crate::util::create_private(&temporary)?;
                created = true;
                use std::io::Write;
                file.write_all(content)
                    .with_context(|| format!("writing {}", temporary.display()))?;
                file.sync_all()
                    .with_context(|| format!("flushing {}", temporary.display()))?;
                fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))?;
                fs::rename(&temporary, entry)
                    .with_context(|| format!("restoring {}", entry.display()))?;
                crate::util::sync_dir(parent)
                    .with_context(|| format!("syncing {}", parent.display()))?;
                Ok(())
            })();
            if result.is_err() && created {
                let _ = fs::remove_file(&temporary);
            }
            result
        }
        None => match fs::symlink_metadata(entry) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("reading {}", entry.display())),
            Ok(_) => match fs::remove_file(entry) {
                Ok(()) => {
                    if let Some(parent) = entry.parent() {
                        crate::util::sync_dir(parent)?;
                    }
                    Ok(())
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error).with_context(|| format!("removing {}", entry.display())),
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::host::HostPackage;
    use crate::container::layout;
    use crate::container::plan::PackageMetadata;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::Command;

    struct EmptyHost;

    impl HostIndex for EmptyHost {
        fn package(
            &self,
            _name: &str,
            _constraint: Option<&crate::container::depends::VersionConstraint>,
        ) -> Result<Option<HostPackage>> {
            Ok(None)
        }
    }

    fn build_deb(work: &Path) -> PathBuf {
        let package = work.join("package");
        fs::create_dir_all(package.join("DEBIAN")).unwrap();
        let mut control = fs::File::create(package.join("DEBIAN/control")).unwrap();
        control
            .write_all(
                b"Package: app\nVersion: 1\nArchitecture: amd64\nMaintainer: test\nDescription: test\n",
            )
            .unwrap();
        fs::create_dir_all(package.join("usr/bin")).unwrap();
        let binary = package.join("usr/bin/app");
        fs::write(&binary, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        let deb = work.join("app.deb");
        let status = Command::new("dpkg-deb")
            .arg("--build")
            .arg(&package)
            .arg(&deb)
            .status()
            .unwrap();
        assert!(status.success());
        deb
    }

    #[test]
    fn recovery_does_not_replace_a_user_launcher() {
        let work = tempfile::tempdir().unwrap();
        let launcher = work.path().join("app");
        fs::write(&launcher, b"#!/bin/sh\n# user program\n").unwrap();
        let error = restore_entry(&launcher, Some(b"#!/bin/sh\n# moirse launcher\n"))
            .expect_err("recovery replaced a user file");
        assert!(format!("{error:#}").contains("not a Portalis launcher"));
        assert_eq!(fs::read(&launcher).unwrap(), b"#!/bin/sh\n# user program\n");
        let error = restore_entry(&launcher, None).expect_err("recovery removed a user file");
        assert!(format!("{error:#}").contains("not a Portalis launcher"));
        assert!(launcher.exists());
    }

    #[test]
    fn publishes_a_container_and_manifest() {
        let work = tempfile::tempdir().unwrap();
        let archive = build_deb(work.path());
        let paths = Paths::at(work.path());
        let digest = crate::util::sha256_file(&archive).unwrap();
        let installed = install(&paths, &archive, &digest, &EmptyHost, &[]).unwrap();
        let plan = &installed.plan;
        let id = &installed.id;
        assert_eq!(
            id,
            &layout::container_id(
                &plan.metadata.name,
                &plan.metadata.version,
                &crate::util::sha256_file(&archive).unwrap()
            )
        );
        assert!(layout::root(&paths, id).join("usr/bin/app").is_file());
        assert_eq!(
            fs::metadata(layout::directory(&paths, id))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        let qualified = layout::qualified_launcher(&paths, "app", layout::short_id(id));
        assert!(qualified.is_file());
        assert!(paths.under_path(Path::new("/usr/bin/app")).is_file());
        let launcher =
            fs::read_to_string(paths.under_path(Path::new("/usr/bin/app"))).unwrap();
        assert!(launcher.contains(&format!("# portalis-container-id={id}")));
        let manifest = layout::read_manifest(&paths, id).unwrap();
        assert_eq!(manifest.plan.metadata.name, "app");
        assert_eq!(manifest.entry.as_deref(), Some("/usr/bin/app"));
        assert_eq!(
            manifest.archive_sha256,
            crate::util::sha256_file(&archive).unwrap()
        );
        assert_eq!(
            plan.metadata,
            PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            }
        );
        assert_eq!(installed.entry.as_deref(), Some("/usr/bin/app"));
        let entry = paths.under_path(Path::new("/usr/bin/app"));
        crate::container::remove::remove(&paths, &layout::selector("app", id)).unwrap();
        assert!(!layout::root(&paths, id).exists());
        assert!(!entry.exists());
        assert!(!qualified.exists());
        assert!(layout::read_manifest(&paths, id).is_err());
    }

    #[test]
    fn finds_a_symlinked_entry() {
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![crate::container::plan::PlanEntry {
                source: PathBuf::from("/nonexistent"),
                target: "/usr/bin/app".into(),
                host_path: None,
                mode: 0o777,
                kind: PlanEntryKind::Symlink {
                    target: "/opt/app".into(),
                },
                origin: PlanEntryOrigin::Package,
            }],
            missing: Vec::new(),
        };
        assert_eq!(find_entry(&plan).as_deref(), Some("/usr/bin/app"));
    }

    #[test]
    fn recover_publish_rolls_back_an_uncommitted_transaction() {
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let id = "app-1-abc".to_string();
        let qualified = layout::qualified_launcher(&paths, "app", layout::short_id(&id));
        let bare = layout::bare_launcher(&paths, "app");
        let record = PublishJournal {
            committed: false,
            id: id.clone(),
            name: "app".into(),
            qualified: Some(b"#!/bin/sh\n# portalis-container-id=old\n".to_vec()),
            activate_bare: true,
            bare: None,
            bare_path: Some("/usr/local/bin/app".into()),
            active_path: None,
            archived_path: None,
            archived_id: None,
            archived_qualified: None,
            archived_manifest: None,
            launcher_backups: Vec::new(),
        };
        let transaction = create_publish_transaction(&paths, &record).unwrap();
        let destination = layout::directory(&paths, &id);
        fs::create_dir_all(destination.join("root")).unwrap();
        fs::create_dir_all(bare.parent().unwrap()).unwrap();
        fs::write(&qualified, b"#!/bin/sh\n# portalis-container-id=new\n").unwrap();
        fs::write(&bare, b"#!/bin/sh\n# portalis-container-id=new\n").unwrap();

        recover_publish(&paths).unwrap();

        assert!(!destination.exists());
        assert_eq!(
            fs::read(&qualified).unwrap(),
            b"#!/bin/sh\n# portalis-container-id=old\n"
        );
        assert!(!bare.exists(), "the new bare launcher survived rollback");
        assert!(!transaction.exists());
    }

    #[test]
    fn recover_publish_rolls_back_a_failed_first_install() {
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let id = "app-1-first".to_string();
        let qualified = layout::qualified_launcher(&paths, "app", layout::short_id(&id));
        let bare = layout::bare_launcher(&paths, "app");
        let record = PublishJournal {
            committed: false,
            id: id.clone(),
            name: "app".into(),
            qualified: None,
            activate_bare: true,
            bare: None,
            bare_path: Some("/usr/local/bin/app".into()),
            active_path: None,
            archived_path: None,
            archived_id: None,
            archived_qualified: None,
            archived_manifest: None,
            launcher_backups: Vec::new(),
        };
        let transaction = create_publish_transaction(&paths, &record).unwrap();
        let destination = layout::directory(&paths, &id);
        fs::create_dir_all(destination.join("root")).unwrap();
        fs::create_dir_all(bare.parent().unwrap()).unwrap();
        fs::write(&bare, b"#!/bin/sh\n# portalis-container-id=new\n").unwrap();

        recover_publish(&paths).unwrap();

        assert!(!destination.exists());
        assert!(!qualified.exists());
        assert!(!bare.exists());
        assert!(!transaction.exists());
    }

    #[test]
    fn recover_publish_keeps_a_committed_transaction() {
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let id = "app-1-def".to_string();
        let destination = layout::directory(&paths, &id);
        fs::create_dir_all(&destination).unwrap();
        let record = PublishJournal {
            committed: true,
            id,
            name: "app".into(),
            qualified: None,
            activate_bare: false,
            bare: None,
            bare_path: None,
            active_path: None,
            archived_path: None,
            archived_id: None,
            archived_qualified: None,
            archived_manifest: None,
            launcher_backups: Vec::new(),
        };
        let transaction = create_publish_transaction(&paths, &record).unwrap();

        recover_publish(&paths).unwrap();

        assert!(destination.exists());
        assert!(!transaction.exists());
    }
}
