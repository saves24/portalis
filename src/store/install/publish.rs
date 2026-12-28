use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::AtomicU64;

use super::super::layout;
use super::entries::{ensure_store_destination_absent, find_host_entry};
use super::state::{preserve_store_state, write_config_baseline};
use super::Installed;
use crate::paths::Paths;
use crate::store::plan::StorePlan;

mod transaction;
pub(super) use transaction::{
    commit_publish, create_publish_transaction, fail_publish, remove_publish_transaction,
    write_publish_journal,
};
pub(crate) use transaction::{reconcile_pending_profile, recover_publish};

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
    let privileged: Vec<String> = plan
        .privileged_entries()
        .into_iter()
        .map(|entry| entry.target.clone())
        .collect();
    if !paths.allows_privileged_files() && !privileged.is_empty() {
        bail!(
            "user scope cannot install setuid/setgid or capability targets ({}); install them from the system/root scope",
            privileged.join(", ")
        );
    }
    if !paths.allows_lifecycle_hooks()
        && plan.package_lifecycle.iter().any(|lifecycle| {
            !lifecycle.scripts.is_empty()
                || !lifecycle.triggers.is_empty()
                || !lifecycle.intercepted_services.is_empty()
        })
    {
        bail!("user scope cannot run system package lifecycle hooks; install from the system/root scope");
    }
    let mut integration = Vec::new();
    if !paths.allows_host_services() {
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
    let runtime_policy_path = payload.join(".portalis-runtime.json");
    let runtime_policy = match fs::symlink_metadata(&runtime_policy_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::store::layout::RuntimePolicy::default()
        }
        Err(error) => {
            return Err(fail_publish(
                paths,
                &transaction,
                &record,
                anyhow::anyhow!("inspecting {}: {error}", runtime_policy_path.display()),
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(fail_publish(
                paths,
                &transaction,
                &record,
                anyhow::anyhow!(
                    "runtime policy sidecar {} must be a regular file, not a symlink or other file type",
                    runtime_policy_path.display()
                ),
            ));
        }
        Ok(_) => match fs::read(&runtime_policy_path) {
            Ok(body) => {
                match serde_json::from_slice::<crate::store::layout::RuntimePolicy>(&body) {
                    Ok(policy) => policy,
                    Err(error) => {
                        return Err(fail_publish(
                            paths,
                            &transaction,
                            &record,
                            anyhow::anyhow!("parsing {}: {error:#}", runtime_policy_path.display()),
                        ));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                crate::store::layout::RuntimePolicy::default()
            }
            Err(error) => {
                return Err(fail_publish(
                    paths,
                    &transaction,
                    &record,
                    anyhow::anyhow!("reading {}: {error}", runtime_policy_path.display()),
                ));
            }
        },
    };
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
    if let Err(error) =
        layout::record_runtime_policy(&payload.join("manifest.json"), runtime_policy)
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

pub(crate) fn mark_profile_synced(
    _paths: &Paths,
    transaction: &Path,
    record: &PublishJournal,
) -> Result<()> {
    let synced = PublishJournal {
        committed: true,
        profile_synced: true,
        ..record.clone()
    };
    write_publish_journal(transaction, &synced)?;
    remove_publish_transaction(transaction)
}
