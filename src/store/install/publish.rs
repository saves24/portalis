use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::AtomicU64;

use super::super::layout;
use super::entries::{ensure_store_destination_absent, find_host_entry};
use super::state::preserve_store_state;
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
    pub(super) id: crate::store::layout::StoreId,
    pub(super) name: crate::store::layout::StoreId,
    #[serde(default)]
    pub(super) store_directory: Option<crate::store::layout::StoreId>,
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
    if plan
        .package_lifecycle
        .iter()
        .any(crate::store::lifecycle::lifecycle_has_effective_hooks)
    {
        crate::store::lifecycle::ensure_lifecycle_scope(paths)?;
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

/// Fails when processes still use the published store tree.
pub(crate) fn ensure_store_not_in_use(paths: &Paths, existing: &layout::StoreEntry) -> Result<()> {
    let name = existing.manifest.plan.metadata.name.clone();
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
        ensure_store_not_in_use(paths, existing)?;
    } else {
        ensure_store_destination_absent(&destination)?;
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
        id: crate::store::layout::StoreId::parse(&id)?,
        name: crate::store::layout::StoreId::parse(&name)?,
        store_directory: existing_same
            .as_ref()
            .map(|_| crate::store::layout::StoreId::parse(&directory))
            .transpose()?,
    };
    let transaction = create_publish_transaction(paths, &record)?;
    let prepared = (|| -> Result<()> {
        if let Some(previous) = previous.as_ref() {
            preserve_store_state(previous, &payload)?;
        }
        crate::store::permissions::validate_plan_permissions_scope(&plan, paths.is_user())?;
        let expected_capabilities = plan.expected_capabilities()?;
        crate::file_capability::ensure_tree_capabilities(
            &payload,
            &expected_capabilities,
            &format!("staged store {name} {version}"),
        )?;
        crate::store::root::validate_store_tree(&payload)?;
        let manifest = layout::Manifest {
            id: id.clone(),
            archive_sha256,
            entry: entry.clone(),
            commands: detected.commands.clone(),
            host_entry: host_entry.clone(),
            plan: plan.clone(),
            runtime_capability: Some(detected),
            plan_fingerprint: Some(crate::store::plan::plan_fingerprint(&plan)),
        };
        layout::write_manifest_file(&payload.join("manifest.json"), &manifest)?;
        crate::util::make_tree_read_only(&payload)?;
        // Directory rename needs write permission on the moved directory itself.
        fs::set_permissions(&payload, fs::Permissions::from_mode(0o755))
            .with_context(|| format!("setting permissions on {}", payload.display()))?;
        if existing_same.is_some() {
            let backup = transaction.join("previous");
            crate::util::make_dir_writable(&destination)?;
            match crate::util::host_fs::renameat2_flags(&destination, &payload, 2) {
                Ok(()) => {
                    fs::rename(&payload, &backup)
                        .with_context(|| format!("moving the replaced store to {}", backup.display()))?;
                    crate::util::sync_dir(&layout::stores(paths))?;
                }
                Err(error)
                    if matches!(
                        error
                            .downcast_ref::<std::io::Error>()
                            .and_then(|error| error.raw_os_error()),
                        Some(libc::EINVAL) | Some(libc::ENOSYS)
                    ) =>
                {
                    fs::rename(&destination, &backup)
                        .with_context(|| "moving the existing store aside for reinstall")?;
                    crate::util::sync_dir(&layout::stores(paths))?;
                    std::fs::rename(&payload, &destination)
                        .with_context(|| format!("publishing {}", destination.display()))?;
                }
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!(
                            "exchanging {} with {}",
                            destination.display(),
                            payload.display()
                        )
                    })
                }
            }
        } else {
            std::fs::rename(&payload, &destination)
                .with_context(|| format!("publishing {}", destination.display()))?;
        }
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o555))
            .with_context(|| format!("setting permissions on {}", destination.display()))?;
        crate::util::sync_dir(&layout::stores(paths))?;
        Ok(())
    })();
    if let Err(error) = prepared {
        let _ = crate::util::make_tree_writable(&payload);
        return Err(fail_publish(paths, &transaction, &record, error));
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
