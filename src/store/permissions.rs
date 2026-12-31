//! Store-internal path ownership and mode policy.

use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use super::plan::{PlanEntry, PlanEntryKind, StorePlan};

const CODE_ROOTS: &[&str] = &[
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/libexec",
    "/lib",
    "/lib64",
];

const SYSTEM_ROOTS: &[&str] = &[
    "/usr", "/etc", "/var", "/opt", "/bin", "/sbin", "/lib", "/lib64", "/run",
];

fn under(path: &str, root: &str) -> bool {
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn clean_absolute_target(target: &str) -> bool {
    let path = Path::new(target);
    path.is_absolute()
        && !path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
}

fn is_root_target(target: &str) -> bool {
    let path = Path::new(target);
    path.is_absolute()
        && path.components().all(|component| {
            matches!(
                component,
                std::path::Component::RootDir | std::path::Component::CurDir
            )
        })
}

fn is_opt_code_file(target: &str, mode: u32) -> bool {
    if !under(target, "/opt") {
        return false;
    }
    if mode & 0o111 != 0 {
        return true;
    }
    Path::new(target)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.contains(".so"))
}

fn is_critical_file(target: &str, entry: &PlanEntry) -> bool {
    matches!(entry.kind, PlanEntryKind::File { .. })
        && (CODE_ROOTS.iter().any(|root| under(target, root))
            || is_opt_code_file(target, entry.mode))
}

fn is_standard_critical_directory(target: &str) -> bool {
    target == "/usr" || target == "/opt" || CODE_ROOTS.iter().any(|root| under(target, root))
}

fn add_ancestors(target: &str, set: &mut BTreeSet<String>) {
    let mut current = Path::new(target).parent();
    while let Some(parent) = current {
        let text = parent.to_string_lossy();
        if text == "/" || text.is_empty() {
            break;
        }
        if set.contains(text.as_ref()) {
            break;
        }
        set.insert(text.into_owned());
        current = parent.parent();
    }
}

fn critical_targets(plan: &StorePlan) -> Result<BTreeSet<String>> {
    let mut critical = BTreeSet::new();
    for entry in &plan.entries {
        if is_root_target(&entry.target) {
            continue;
        }
        if !clean_absolute_target(&entry.target) {
            continue;
        }
        if matches!(entry.kind, PlanEntryKind::Symlink { .. }) {
            continue;
        }
        if is_critical_file(&entry.target, entry)
            || (matches!(entry.kind, PlanEntryKind::Directory)
                && is_standard_critical_directory(&entry.target))
        {
            critical.insert(entry.target.clone());
            add_ancestors(&entry.target, &mut critical);
        }
    }
    Ok(critical)
}

fn validate_policy(
    target: &str,
    kind: &PlanEntryKind,
    mode: u32,
    uid: u32,
    critical: &BTreeSet<String>,
    user_scope: bool,
) -> Result<()> {
    if matches!(kind, PlanEntryKind::Symlink { .. }) {
        return Ok(());
    }
    if is_root_target(target) {
        return Ok(());
    }
    if SYSTEM_ROOTS.contains(&target) {
        let current_uid = unsafe { libc::geteuid() };
        if uid != 0 && !(user_scope && uid == current_uid) {
            bail!("store system directory {target} must be owned by root (uid {uid})");
        }
        if !user_scope && mode & 0o022 != 0 {
            bail!(
                "store system directory {target} must not be group/other writable (mode {mode:o})"
            );
        }
    }
    if !user_scope && uid >= 1000 && (under(target, "/usr") || under(target, "/opt")) {
        bail!("store code path {target} must not be owned by unprivileged uid {uid}");
    }
    let critical_path = critical.contains(target)
        || (matches!(kind, PlanEntryKind::File { .. }) && is_opt_code_file(target, mode))
        || (matches!(kind, PlanEntryKind::Directory) && is_standard_critical_directory(target));
    if critical_path && mode & 0o022 != 0 {
        bail!("store critical path {target} must not be group/other writable (mode {mode:o})");
    }
    if under(target, "/etc") && mode & 0o022 != 0 {
        let etc_setgid_dir = matches!(kind, PlanEntryKind::Directory)
            && (mode & 0o2000) != 0
            && (mode & 0o4000) == 0
            && (mode & 0o002) == 0;
        if !etc_setgid_dir {
            bail!("store config path {target} must not be group/other writable (mode {mode:o})");
        }
    }
    if [
        "/var/lib",
        "/var/log",
        "/var/cache",
        "/var/spool",
        "/run",
        "/var/run",
    ]
    .iter()
    .any(|root| under(target, root))
        && mode & 0o002 != 0
    {
        bail!("store service data path {target} must not be world-writable (mode {mode:o})");
    }
    Ok(())
}

fn validate_declared_capabilities(plan: &StorePlan) -> Result<()> {
    for entry in &plan.entries {
        let Some(encoded) = &entry.original_capability else {
            continue;
        };
        if !matches!(entry.kind, PlanEntryKind::File { .. }) {
            bail!(
                "store entry {} declares file capabilities but is not a regular file",
                entry.target
            );
        }
        crate::file_capability::decode_capability_hex(encoded)
            .with_context(|| format!("invalid file capability metadata for {}", entry.target))?;
    }
    Ok(())
}

fn validate_privileged_entries(plan: &StorePlan) -> Result<()> {
    for entry in &plan.entries {
        if entry.declared_special_mode().is_none() && entry.original_capability.is_none() {
            continue;
        }
        let original = entry.original_mode.unwrap_or(entry.mode) & 0o7777;
        // Service data and configuration directories may carry setgid (never
        // setuid) and be group-writable; the unprivileged-uid and
        // world-writable constraints still apply.
        let service_setgid_dir = matches!(entry.kind, PlanEntryKind::Directory)
            && (under(&entry.target, "/var") || under(&entry.target, "/etc"))
            && entry.original_capability.is_none()
            && original & 0o4000 == 0
            && original & 0o2000 != 0;

        if !service_setgid_dir && !matches!(entry.kind, PlanEntryKind::File { .. }) {
            bail!(
                "store entry {} declares privileged metadata but is not a regular file",
                entry.target
            );
        }
        let (uid, _, _) = plan.owners.get(&entry.target).copied().unwrap_or((0, 0, 0));
        if uid >= 1000 {
            bail!(
                "store privileged entry {} must not be owned by an unprivileged uid {uid}",
                entry.target
            );
        }
        if service_setgid_dir {
            if original & 0o002 != 0 || entry.mode & 0o002 != 0 {
                bail!(
                    "store privileged entry {} must not be world writable",
                    entry.target
                );
            }
            continue;
        }
        if original & 0o022 != 0 || entry.mode & 0o022 != 0 {
            bail!(
                "store privileged entry {} must not be group/other writable",
                entry.target
            );
        }
    }
    Ok(())
}

fn validate_privileged_ancestor_metadata(
    target: &str,
    ancestor: &str,
    uid: u32,
    mode: u32,
    is_dir: bool,
) -> Result<()> {
    if !is_dir {
        bail!("store privileged entry {target} has a non-directory ancestor {ancestor}");
    }
    if uid != 0 {
        bail!(
            "store privileged entry {target} has ancestor {ancestor} owned by uid {uid}, expected root"
        );
    }
    if mode & 0o022 != 0 {
        let shared_var = matches!(
            ancestor,
            "/var"
                | "/var/backups"
                | "/var/cache"
                | "/var/crash"
                | "/var/lib"
                | "/var/local"
                | "/var/lock"
                | "/var/log"
                | "/var/mail"
                | "/var/opt"
                | "/var/run"
                | "/var/spool"
                | "/var/tmp"
        );
        let safe_shared = shared_var && ((mode & 0o002) == 0 || (mode & 0o1000) != 0);
        if !safe_shared {
            bail!(
                "store privileged entry {target} has group/other writable ancestor {ancestor} (mode {mode:o})"
            );
        }
    }
    Ok(())
}

fn validate_plan_privileged_ancestors(plan: &StorePlan) -> Result<()> {
    for entry in &plan.entries {
        if entry.declared_special_mode().is_none() && entry.original_capability.is_none() {
            continue;
        }
        let Some(mut current) = Path::new(&entry.target).parent() else {
            continue;
        };
        while let Some(parent) = current.to_str() {
            if parent == "/" || parent.is_empty() {
                break;
            }
            if let Some(ancestor) = plan
                .entries
                .iter()
                .find(|candidate| candidate.target == parent)
            {
                let is_dir = matches!(ancestor.kind, PlanEntryKind::Directory);
                let (uid, _, _) = plan.owners.get(parent).copied().unwrap_or((0, 0, 0));
                validate_privileged_ancestor_metadata(
                    &entry.target,
                    parent,
                    uid,
                    ancestor.mode,
                    is_dir,
                )?;
            }
            let Some(next) = Path::new(parent).parent() else {
                break;
            };
            current = next;
        }
    }
    Ok(())
}

fn validate_assembled_privileged_ancestors(plan: &StorePlan, root: &Path) -> Result<()> {
    for entry in &plan.entries {
        if entry.declared_special_mode().is_none() && entry.original_capability.is_none() {
            continue;
        }
        let relative = Path::new(&entry.target).strip_prefix("/")?;
        let mut current = root.to_path_buf();
        let components: Vec<_> = relative.components().collect();
        for component in components.iter().take(components.len().saturating_sub(1)) {
            current.push(component.as_os_str());
            let metadata = std::fs::symlink_metadata(&current)
                .with_context(|| format!("inspecting privileged ancestor {}", current.display()))?;
            let ancestor = format!("/{}", current.strip_prefix(root)?.to_string_lossy());
            if metadata.file_type().is_symlink() {
                bail!(
                    "store privileged entry {} has symlinked ancestor {}",
                    entry.target,
                    ancestor
                );
            }
            validate_privileged_ancestor_metadata(
                &entry.target,
                &ancestor,
                metadata.uid(),
                metadata.mode(),
                metadata.is_dir(),
            )?;
        }
    }
    Ok(())
}


pub(crate) fn validate_plan_permissions_scope(plan: &StorePlan, user_scope: bool) -> Result<()> {
    if user_scope {
        let privileged: Vec<String> = plan
            .entries
            .iter()
            .filter(|entry| {
                entry.declared_special_mode().is_some() || entry.original_capability.is_some()
            })
            .map(|entry| entry.target.clone())
            .collect();
        if !privileged.is_empty() {
            bail!(
                "user scope cannot install setuid/setgid or capability targets ({}); use system/root scope",
                privileged.join(", ")
            );
        }
    }
    validate_declared_capabilities(plan)?;
    validate_privileged_entries(plan)?;
    validate_plan_privileged_ancestors(plan)?;
    let critical = critical_targets(plan)?;
    for entry in &plan.entries {
        if !clean_absolute_target(&entry.target) {
            continue;
        }
        let uid = plan
            .owners
            .get(&entry.target)
            .map(|(uid, _, _)| *uid)
            .unwrap_or(0);
        validate_policy(
            &entry.target,
            &entry.kind,
            entry.original_mode.unwrap_or(entry.mode) & 0o7777,
            uid,
            &critical,
            user_scope,
        )?;
    }
    Ok(())
}


pub(crate) fn validate_assembled_permissions_scope(
    plan: &StorePlan,
    root: &Path,
    user_scope: bool,
) -> Result<()> {
    validate_declared_capabilities(plan)?;
    validate_privileged_entries(plan)?;
    validate_assembled_privileged_ancestors(plan, root)?;
    let critical = critical_targets(plan)?;
    for entry in &plan.entries {
        if matches!(entry.kind, PlanEntryKind::Symlink { .. }) {
            continue;
        }
        if is_root_target(&entry.target) || !clean_absolute_target(&entry.target) {
            continue;
        }
        let relative = Path::new(&entry.target).strip_prefix("/")?;
        let metadata = match crate::file_capability::metadata_in_root(root, relative) {
            Ok(metadata) => metadata,
            Err(state) => bail!(
                "store path {} could not be safely inspected for permissions: {}",
                entry.target,
                state.description()
            ),
        };
        if (entry.declared_special_mode().is_some() || entry.original_capability.is_some())
            && metadata.uid() >= 1000
        {
            bail!(
                "store privileged entry {} is owned by an unprivileged uid {}",
                entry.target,
                metadata.uid()
            );
        }
        validate_policy(
            &entry.target,
            &entry.kind,
            metadata.mode() & 0o7777,
            metadata.uid(),
            &critical,
            user_scope,
        )?;
    }
    let known: BTreeSet<&str> = plan
        .entries
        .iter()
        .map(|entry| entry.target.as_str())
        .collect();
    for target in &critical {
        if known.contains(target.as_str()) {
            continue;
        }
        let relative = Path::new(target).strip_prefix("/")?;
        let metadata = match crate::file_capability::metadata_in_root(root, relative) {
            Ok(metadata) => metadata,
            Err(state) => bail!(
                "store critical directory {target} could not be safely inspected: {}",
                state.description()
            ),
        };
        if !metadata.is_dir() {
            bail!("store critical ancestor {target} is not a directory");
        }
        validate_policy(
            target,
            &PlanEntryKind::Directory,
            metadata.mode() & 0o7777,
            metadata.uid(),
            &critical,
            user_scope,
        )?;
    }
    Ok(())
}

