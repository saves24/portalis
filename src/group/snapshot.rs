//! Group snapshot maintenance: build a new generation from current declarations,
//! publish it atomically and keep only the most recent generations.

use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use crate::paths::Paths;
use crate::store::layout::{self, StoreEntry};
use crate::store::plan::PlanEntryKind;
use crate::util;

use super::declaration::{self, Declaration};
use super::model::{
    self, write_private_atomic, GroupRecord, Role, Snapshot, SnapshotMember, GROUP_SCHEMA,
    KEEP_GENERATIONS, RESOLVER_VERSION, SNAPSHOT_SCHEMA,
};
use super::resolver::{self, MemberPlan};
use super::units;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SyncOutcome {
    pub(crate) group: String,
    pub(crate) generation: u64,
    pub(crate) changed: bool,
}

#[derive(Clone)]
struct ActiveStore {
    entry: StoreEntry,
    software: String,
    declaration: Option<Declaration>,
}

fn active_stores(paths: &Paths) -> Result<Vec<ActiveStore>> {
    let entries = layout::list_active_entries(paths)?;
    let mut out = Vec::new();
    for entry in entries {
        let software = entry.manifest.plan.metadata.name.clone();
        let declaration = match declaration::read_for_root(&entry.path) {
            Ok(declaration) => declaration,
            Err(error) => {
                util::warn(format_args!(
                    "group declaration in {} was ignored: {error:#}",
                    entry.path.display()
                ));
                None
            }
        };
        out.push(ActiveStore {
            entry,
            software,
            declaration,
        });
    }
    Ok(out)
}

fn unit_names_for(entry: &StoreEntry, declaration: Option<&Declaration>) -> Vec<String> {
    if let Some(declaration) = declaration {
        if !declaration.units.is_empty() {
            return declaration.units.clone();
        }
    }
    let prefix = format!("{}/", units::UNIT_DIR);
    let mut names: BTreeSet<String> = entry
        .manifest
        .host_integration
        .iter()
        .filter_map(|item| item.path.strip_prefix(&prefix))
        .filter(|name| !name.contains('/'))
        .map(|name| name.to_string())
        .collect();
    // Unit files shipped by the store remain the source of truth even when
    // store-level host integration skipped them (for example because the
    // unit slot is already owned by the group integration).
    for plan_entry in &entry.manifest.plan.entries {
        if !matches!(plan_entry.kind, PlanEntryKind::File { .. }) {
            continue;
        }
        let Some(name) = plan_entry.target.rsplit('/').next() else {
            continue;
        };
        if !name.ends_with(".service") || !plan_entry.target.contains("/systemd/system/") {
            continue;
        }
        if crate::store::host_integration::unit_belongs_to_manifest(
            &entry.manifest,
            &plan_entry.target,
        ) {
            names.insert(name.to_string());
        }
    }
    names.into_iter().collect()
}

fn find_store<'a>(stores: &'a [ActiveStore], software: &str) -> Option<&'a ActiveStore> {
    stores.iter().find(|item| item.software == software)
}

struct DesiredMember {
    member: SnapshotMember,
    source: Option<StoreEntry>,
}

fn build_from_main(
    stores: &[ActiveStore],
    main: &ActiveStore,
    declaration: &Declaration,
    previous: Option<&Snapshot>,
) -> Vec<DesiredMember> {
    let mut desired = Vec::new();
    let mut seen = BTreeSet::new();
    let previous_units = |software: &str| -> Vec<String> {
        previous
            .and_then(|snapshot| snapshot.members.iter().find(|m| m.software == software))
            .map(|m| m.units.clone())
            .unwrap_or_default()
    };
    push_member(
        &mut desired,
        &mut seen,
        stores,
        &main.software,
        Role::Main,
        true,
        Some(main),
        previous,
        &previous_units,
    );
    for software in &declaration.required {
        push_named(
            &mut desired,
            &mut seen,
            stores,
            software,
            Role::Support,
            true,
            previous,
            &previous_units,
        );
    }
    for software in &declaration.optional {
        push_named(
            &mut desired,
            &mut seen,
            stores,
            software,
            Role::Support,
            false,
            previous,
            &previous_units,
        );
    }
    desired
}

#[allow(clippy::too_many_arguments)]
fn push_member(
    desired: &mut Vec<DesiredMember>,
    seen: &mut BTreeSet<String>,
    stores: &[ActiveStore],
    software: &str,
    role: Role,
    required: bool,
    found: Option<&ActiveStore>,
    _previous: Option<&Snapshot>,
    previous_units: &dyn Fn(&str) -> Vec<String>,
) {
    if !seen.insert(software.to_string()) {
        return;
    }
    let member = match found {
        Some(active) => SnapshotMember {
            role,
            required,
            software: software.to_string(),
            store_id: active.entry.id.clone(),
            directory: active
                .entry
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string(),
            manifest_fingerprint: model::manifest_fingerprint(&active.entry.manifest),
            units: unit_names_for(&active.entry, active.declaration.as_ref()),
            missing: false,
        },
        None => SnapshotMember {
            role,
            required,
            software: software.to_string(),
            store_id: String::new(),
            directory: String::new(),
            manifest_fingerprint: String::new(),
            units: previous_units(software),
            missing: true,
        },
    };
    let source = found.map(|active| active.entry.clone());
    desired.push(DesiredMember { member, source });
    let _ = stores;
}

#[allow(clippy::too_many_arguments)]
fn push_named(
    desired: &mut Vec<DesiredMember>,
    seen: &mut BTreeSet<String>,
    stores: &[ActiveStore],
    software: &str,
    role: Role,
    required: bool,
    previous: Option<&Snapshot>,
    previous_units: &dyn Fn(&str) -> Vec<String>,
) {
    let found = find_store(stores, software);
    push_member(
        desired,
        seen,
        stores,
        software,
        role,
        required,
        found,
        previous,
        previous_units,
    );
}

/// Groups known from disk (`/portalis/app_groups/*`).
fn existing_groups(paths: &Paths) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    if let Ok(entries) = fs::read_dir(model::app_groups_root(paths)) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if model::validate_group_name(name) && entry.path().is_dir() {
                    names.insert(name.to_string());
                }
            }
        }
    }
    names
}

fn now() -> String {
    crate::now()
}

/// Recomputes every affected group snapshot and unit integration.
pub(crate) fn sync(paths: &Paths) -> Result<Vec<SyncOutcome>> {
    let stores = active_stores(paths)?;
    let mut group_names = existing_groups(paths);
    for active in &stores {
        if let Some(declaration) = &active.declaration {
            if declaration.role == Role::Main {
                group_names.insert(declaration.name.clone());
            }
        }
    }
    let mut outcomes = Vec::new();
    for group in group_names {
        match sync_group(paths, &stores, &group) {
            Ok(outcome) => outcomes.push(outcome),
            Err(error) => util::warn(format_args!(
                "application group {group} was not updated: {error:#}"
            )),
        }
    }
    Ok(outcomes)
}

/// Warn-only entry point used by store lifecycle operations.
pub(crate) fn sync_after_store_change(paths: &Paths) {
    if let Err(error) = sync(paths) {
        util::warn(format_args!(
            "application group maintenance failed: {error:#}"
        ));
    }
}

fn sync_group(paths: &Paths, stores: &[ActiveStore], group: &str) -> Result<SyncOutcome> {
    let existing_record = model::read_group_record(paths, group);
    let existing_snapshot = model::current_snapshot(paths, group);
    let current_generation = existing_snapshot
        .as_ref()
        .map(|s| s.generation)
        .unwrap_or(0);

    let mains: Vec<&ActiveStore> = stores
        .iter()
        .filter(|c| {
            c.declaration
                .as_ref()
                .is_some_and(|d| d.role == Role::Main && d.name == group)
        })
        .collect();
    if mains.len() > 1 {
        bail!(
            "multiple main stores declare group {group}: {}",
            mains
                .iter()
                .map(|m| m.software.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }

    let (main_software, desired) = if let Some(main) = mains.first().copied() {
        let declaration = main.declaration.clone().expect("main declaration");
        let desired = build_from_main(stores, main, &declaration, existing_snapshot.as_ref());
        (main.software.clone(), desired)
    } else {
        // main store is gone: keep the previous member list and mark all missing
        let Some(previous) = existing_snapshot.as_ref() else {
            bail!("group has no main store and no previous snapshot");
        };
        let mut desired = Vec::new();
        let mut seen = BTreeSet::new();
        for member in &previous.members {
            if !seen.insert(member.software.clone()) {
                continue;
            }
            desired.push(DesiredMember {
                member: SnapshotMember {
                    store_id: String::new(),
                    directory: String::new(),
                    manifest_fingerprint: String::new(),
                    missing: true,
                    ..member.clone()
                },
                source: None,
            });
        }
        let main_software = existing_record
            .as_ref()
            .map(|r| r.main_software.clone())
            .or_else(|| {
                previous
                    .members
                    .iter()
                    .find(|m| m.role == Role::Main)
                    .map(|m| m.software.clone())
            })
            .unwrap_or_default();
        (main_software, desired)
    };
    // Cross-member path conflicts on the present members only.
    let present: Vec<&DesiredMember> = desired.iter().filter(|d| d.source.is_some()).collect();
    let resolver_conflicts = {
        let plans: Vec<MemberPlan<'_>> = present
            .iter()
            .filter_map(|d| {
                d.source.as_ref().map(|entry| MemberPlan {
                    software: d.member.software.as_str(),
                    plan: &entry.manifest.plan,
                })
            })
            .collect();
        resolver::conflicts(&plans)
    };
    if !resolver_conflicts.is_empty() {
        bail!(
            "group {group} has path conflicts: {}",
            resolver_conflicts
                .iter()
                .map(|c| format!("{} ({})", c.path, c.reason))
                .collect::<Vec<_>>()
                .join("; ")
        );
    }

    // Unit ownership and readability checks before publishing.
    let member_stores: BTreeSet<String> = desired
        .iter()
        .filter(|d| d.source.is_some() && !d.member.store_id.is_empty())
        .map(|d| d.member.store_id.clone())
        .collect();
    let mut desired_units: BTreeMap<String, (StoreEntry, String)> = BTreeMap::new();
    for member in &desired {
        let Some(source) = member.source.as_ref() else {
            continue;
        };
        for unit in &member.member.units {
            if desired_units.keys().any(|existing| existing == unit) {
                continue;
            }
            units::check_unit_slot_with(paths, group, unit, &member_stores)
                .with_context(|| format!("group {group} unit {unit}"))?;
            let text = units::read_unit_from_store(source, unit)
                .with_context(|| format!("group {group} unit {unit}"))?;
            let analysis = crate::store::systemd::analyze_unit_for_store(
                &member.member.software,
                unit,
                &member.member.store_id,
                &source.path,
                &text,
                &source.manifest.plan,
            );
            if analysis.blocking || analysis.prepared_view {
                let detail = analysis
                    .diagnostics
                    .iter()
                    .filter(|diagnostic| diagnostic.blocking || diagnostic.warning)
                    .map(|diagnostic| diagnostic.render())
                    .collect::<Vec<_>>()
                    .join("; ");
                let reason = if analysis.prepared_view {
                    "group runtime does not provide the prepared Store view integration yet"
                } else {
                    "store unit compatibility checks"
                };
                bail!("group {group} unit {unit} is blocked by {reason}: {detail}");
            }
            units::expected_member_unit(group, unit, &text)
                .with_context(|| format!("group {group} unit {unit}"))?;
            desired_units.insert(unit.clone(), (source.clone(), text));
        }
    }

    let mut snapshot = Snapshot {
        schema: SNAPSHOT_SCHEMA,
        group: group.to_string(),
        generation: current_generation,
        content_sha256: String::new(),
        resolver_version: RESOLVER_VERSION,
        members: desired.iter().map(|d| d.member.clone()).collect(),
        created: String::new(),
    }
    .with_content_hash();

    let same_content = existing_snapshot
        .as_ref()
        .is_some_and(|current| current.content_sha256 == snapshot.content_sha256);
    if same_content {
        snapshot.created = existing_snapshot
            .as_ref()
            .map(|current| current.created.clone())
            .filter(|created| !created.is_empty())
            .unwrap_or_else(now);
    }

    let mut changed = false;
    let generation = if same_content {
        current_generation
    } else {
        let new_generation = current_generation + 1;
        snapshot.generation = new_generation;
        snapshot.created = now();
        let directory = model::snapshot_dir(paths, group, new_generation);
        model::ensure_real_directory(&model::group_dir(paths, group), 0o755)?;
        model::ensure_real_directory(&model::snapshots_dir(paths, group), 0o755)?;
        model::ensure_real_directory(&directory, 0o755)?;
        let body = serde_json::to_vec_pretty(&snapshot)?;
        write_private_atomic(&model::snapshot_path(paths, group, new_generation), &body)?;
        write_private_atomic(
            &model::current_path(paths, group),
            format!("{new_generation} {}\n", snapshot.content_sha256).as_bytes(),
        )?;
        prune_generations(paths, group, new_generation)?;
        changed = true;
        new_generation
    };

    // Group record and persistent /var.
    if let Some(record) = existing_record.as_ref() {
        if record.main_software != main_software && !same_content {
            let updated = GroupRecord {
                schema: GROUP_SCHEMA,
                name: group.to_string(),
                main_software: main_software.clone(),
                created: record.created.clone(),
            };
            write_private_atomic(
                &model::group_record_path(paths, group),
                &serde_json::to_vec_pretty(&updated)?,
            )?;
        }
    } else {
        let record = GroupRecord {
            schema: GROUP_SCHEMA,
            name: group.to_string(),
            main_software: main_software.clone(),
            created: now(),
        };
        model::ensure_real_directory(&model::group_dir(paths, group), 0o755)?;
        write_private_atomic(
            &model::group_record_path(paths, group),
            &serde_json::to_vec_pretty(&record)?,
        )?;
    }
    model::ensure_real_directory(&model::group_var_dir(paths, group), 0o755)?;

    // Unit maintenance follows the current snapshot.
    changed |= maintain_units(paths, group, &snapshot, &desired_units)?;

    if let Err(error) = update_index(paths, &snapshot, &main_software) {
        crate::util::warn(format_args!(
            "group index update failed for {group}: {error:#}"
        ));
    }

    Ok(SyncOutcome {
        group: group.to_string(),
        generation,
        changed,
    })
}

fn prune_generations(paths: &Paths, group: &str, newest: u64) -> Result<()> {
    let dir = model::snapshots_dir(paths, group);
    let mut generations: Vec<u64> = fs::read_dir(&dir)?
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let name = name.to_str()?;
            name.parse::<u64>().ok()
        })
        .collect();
    generations.sort_unstable();
    while generations.len() as u64 > KEEP_GENERATIONS {
        let oldest = generations.remove(0);
        if oldest == newest {
            continue;
        }
        let path = model::snapshot_dir(paths, group, oldest);
        fs::remove_dir_all(&path).ok();
    }
    Ok(())
}

fn maintain_units(
    paths: &Paths,
    group: &str,
    snapshot: &Snapshot,
    desired_units: &BTreeMap<String, (StoreEntry, String)>,
) -> Result<bool> {
    let mut changed = false;
    // member units present in the snapshot but with a missing store get released
    for member in &snapshot.members {
        if member.missing {
            for unit in &member.units {
                if desired_units.contains_key(unit) {
                    continue;
                }
                if units::release_member_unit(paths, group, unit)? {
                    changed = true;
                }
            }
        }
    }
    // release any group-owned unit not desired any more
    let keep: BTreeSet<String> = desired_units.keys().cloned().collect();
    if units::release_units_not_in(paths, group, &keep)? {
        changed = true;
    }
    let member_stores: BTreeSet<String> = snapshot
        .members
        .iter()
        .filter(|m| !m.missing && !m.store_id.is_empty())
        .map(|m| m.store_id.clone())
        .collect();
    for (unit, (_, text)) in desired_units {
        match units::install_member_unit(paths, group, unit, text, &member_stores) {
            Ok(wrote) => changed |= wrote,
            Err(error) => util::warn(format_args!(
                "group {group} unit {unit} was not integrated: {error:#}"
            )),
        }
    }
    if units::ensure_broker_unit(paths, group)? {
        changed = true;
    }
    if changed {
        units::reload_systemd(paths);
    }
    Ok(changed)
}

fn update_index(paths: &Paths, snapshot: &Snapshot, main_software: &str) -> Result<()> {
    let db_path = paths.db_file();
    if !db_path.exists() {
        return Ok(());
    }
    let conn = rusqlite::Connection::open(&db_path)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO app_groups (name, main_software, current_generation, updated) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(name) DO UPDATE SET main_software=excluded.main_software, current_generation=excluded.current_generation, updated=excluded.updated",
        rusqlite::params![snapshot.group, main_software, snapshot.generation as i64, snapshot.created],
    )?;
    tx.execute(
        "DELETE FROM app_group_members WHERE group_name = ?1",
        [&snapshot.group],
    )?;
    for member in &snapshot.members {
        tx.execute(
            "INSERT OR REPLACE INTO app_group_members (group_name, role, required, software, store_id, manifest_fingerprint, missing, units)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                snapshot.group,
                member.role.as_str(),
                if member.required { 1 } else { 0 },
                member.software,
                member.store_id,
                member.manifest_fingerprint,
                if member.missing { 1 } else { 0 },
                serde_json::to_string(&member.units).unwrap_or_else(|_| "[]".into()),
            ],
        )?;
    }
    tx.execute(
        "INSERT OR REPLACE INTO app_group_snapshots (group_name, generation, content_sha256, created) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![snapshot.group, snapshot.generation as i64, snapshot.content_sha256, snapshot.created],
    )?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests;
