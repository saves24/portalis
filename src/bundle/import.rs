use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use crate::store::depends::{VersionConstraint, VersionOp};
use crate::store::layout::{directory_name, list_entries, read_manifest_file, stores};
use crate::store::plan::PlanEntryKind;
use anyhow::Context;

struct BundleStore {
    dir: PathBuf,
    manifest: crate::store::layout::Manifest,
}

fn verify_store(dir: &Path, manifest: &crate::store::layout::Manifest) -> anyhow::Result<()> {
    crate::store::root::validate_store_tree(dir)?;
    for entry in &manifest.plan.entries {
        let rel = entry.target.trim_start_matches('/');
        let path = dir.join(rel);
        crate::store::root::validate_store_path(dir, &path)?;
        match &entry.kind {
            PlanEntryKind::Directory => {
                let meta = std::fs::symlink_metadata(&path)
                    .with_context(|| format!("missing entry {}", path.display()))?;
                anyhow::ensure!(
                    !meta.file_type().is_symlink() && meta.is_dir(),
                    "entry {} is not a real directory",
                    path.display()
                );
            }
            PlanEntryKind::File { sha256 } => {
                let meta = std::fs::symlink_metadata(&path)
                    .with_context(|| format!("missing entry {}", path.display()))?;
                anyhow::ensure!(
                    !meta.file_type().is_symlink() && meta.is_file(),
                    "entry {} is not a regular file",
                    path.display()
                );
                let actual = crate::store::cas::hash_verified_source(&path)?;
                anyhow::ensure!(actual == *sha256, "sha256 mismatch for {}", path.display());
            }
            PlanEntryKind::Symlink { target } => {
                let meta = std::fs::symlink_metadata(&path)
                    .with_context(|| format!("missing entry {}", path.display()))?;
                anyhow::ensure!(
                    meta.file_type().is_symlink(),
                    "entry {} is not a symlink",
                    path.display()
                );
                let actual = std::fs::read_link(&path)?.to_string_lossy().to_string();
                anyhow::ensure!(
                    actual == *target,
                    "symlink target mismatch for {}",
                    path.display()
                );
            }
        }
    }
    crate::elf::ensure_compatible_tree(dir)?;
    Ok(())
}

fn constraint_ok(version: &str, constraint: &VersionConstraint) -> bool {
    let order = match crate::resolve::compare_versions(version, &constraint.version) {
        Some(o) => o,
        None => return false,
    };
    match constraint.op {
        VersionOp::StrictlyBefore => order == std::cmp::Ordering::Less,
        VersionOp::BeforeOrEqual => order != std::cmp::Ordering::Greater,
        VersionOp::Exactly => order == std::cmp::Ordering::Equal,
        VersionOp::AfterOrEqual => order != std::cmp::Ordering::Less,
        VersionOp::StrictlyAfter => order == std::cmp::Ordering::Greater,
    }
}

fn visit(
    name: &str,
    store_map: &BTreeMap<String, BundleStore>,
    state: &mut HashMap<String, u8>,
    out: &mut Vec<String>,
) -> anyhow::Result<()> {
    if let Some(flag) = state.get(name).copied() {
        if flag == 1 {
            anyhow::bail!("cyclic dependency involving store {}", name);
        }
        if flag == 2 {
            return Ok(());
        }
    }
    let bs = store_map
        .get(name)
        .ok_or_else(|| anyhow::anyhow!("unknown dependency store {}", name))?;
    state.insert(name.to_string(), 1);
    for group in &bs.manifest.plan.metadata.depends {
        let mut chosen = None;
        for alt in &group.alternatives {
            if let Some(dep_bs) = store_map.get(&alt.package) {
                let ok = match &alt.constraint {
                    Some(c) => constraint_ok(&dep_bs.manifest.plan.metadata.version, c),
                    None => true,
                };
                if ok {
                    chosen = Some(dep_bs.manifest.plan.metadata.name.clone());
                    break;
                }
            }
        }
        let dep_name = chosen.ok_or_else(|| {
            anyhow::anyhow!(
                "missing dependency for store {}: no alternative of {:?} is available",
                name,
                group
                    .alternatives
                    .iter()
                    .map(|a| a.package.as_str())
                    .collect::<Vec<_>>()
            )
        })?;
        visit(&dep_name, store_map, state, out)?;
    }
    state.insert(name.to_string(), 2);
    out.push(name.to_string());
    Ok(())
}

fn dependency_order(
    meta: &crate::bundle::BundleMeta,
    store_map: &BTreeMap<String, BundleStore>,
) -> anyhow::Result<Vec<String>> {
    let mut state = HashMap::new();
    let mut out = Vec::new();
    visit(&meta.root, store_map, &mut state, &mut out)?;
    if out.len() != store_map.len() {
        let missing: Vec<&String> = store_map.keys().filter(|k| !out.contains(k)).collect();
        anyhow::bail!("bundle contains unreachable stores: {:?}", missing);
    }
    Ok(out)
}

pub(crate) fn import(
    paths: &crate::paths::Paths,
    bundle: &Path,
    lock: &crate::util::WriteLock,
) -> anyhow::Result<()> {
    let meta = crate::bundle::read_bundle_meta(bundle)
        .context("reading bundle meta")?
        .ok_or_else(|| anyhow::anyhow!("no bundle metadata in {}", bundle.display()))?;
    meta.validate()?;

    let unpack = tempfile::tempdir()?;
    crate::distro::unpack_package(bundle, unpack.path())?;

    let bundle_json = unpack.path().join("bundle.json");
    let bmeta = std::fs::symlink_metadata(&bundle_json)
        .with_context(|| format!("missing {}", bundle_json.display()))?;
    anyhow::ensure!(
        bmeta.file_type().is_file() && !bmeta.file_type().is_symlink(),
        "bundle.json must be a regular file"
    );
    let bytes = std::fs::read(&bundle_json)?;
    let meta = crate::bundle::parse_bundle_meta(&bytes)?;
    meta.validate()?;

    let mut store_map: BTreeMap<String, BundleStore> = BTreeMap::new();
    for rel in &meta.stores {
        let dir = crate::bundle::resolve_bundle_rel_path(unpack.path(), rel)?;
        let dmeta = std::fs::symlink_metadata(&dir)
            .with_context(|| format!("missing store dir {}", dir.display()))?;
        anyhow::ensure!(
            dmeta.is_dir(),
            "store path {} is not a directory",
            dir.display()
        );
        let manifest = read_manifest_file(&dir.join("manifest.json"))?;
        let components: Vec<String> = Path::new(rel)
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(n) => Some(n.to_string_lossy().to_string()),
                _ => None,
            })
            .collect();
        anyhow::ensure!(
            components.len() == 3
                && components[0] == "stores"
                && components[1] == manifest.plan.metadata.name,
            "store path {} does not match stores/<name>/<dir>",
            rel
        );
        let name = components[1].clone();
        let dir_name = components[2].clone();
        anyhow::ensure!(
            dir_name == directory_name(&name, &manifest.plan.metadata.version, &manifest.id),
            "store dir name {} mismatch for {} {}",
            dir_name,
            name,
            manifest.plan.metadata.version
        );
        if store_map.contains_key(&name) {
            anyhow::bail!("duplicate store name {} in bundle", name);
        }
        if store_map.values().any(|s| s.manifest.id == manifest.id) {
            anyhow::bail!("duplicate store id {} in bundle", manifest.id);
        }
        verify_store(&dir, &manifest)?;
        store_map.insert(name, BundleStore { dir, manifest });
    }

    let order = dependency_order(&meta, &store_map)?;
    let root_version = store_map
        .get(&meta.root)
        .map(|bs| bs.manifest.plan.metadata.version.clone())
        .unwrap_or_default();
    let progress = crate::progress::start_bundle(&meta.root, &root_version, paths.is_user(), true);
    crate::progress::enter_phase(0);

    let mut existing: HashMap<String, crate::store::layout::StoreEntry> = HashMap::new();
    for e in list_entries(paths)? {
        existing.insert(e.manifest.id.clone(), e);
    }

    let mut skipped = Vec::new();
    for (name, bs) in &store_map {
        if let Some(ex) = existing.get(&bs.manifest.id) {
            let same = serde_json::to_value(&ex.manifest)? == serde_json::to_value(&bs.manifest)?;
            if same && verify_store(&ex.path, &ex.manifest).is_ok() {
                skipped.push(name.clone());
                continue;
            }
            anyhow::bail!(
                "store {} already exists with different content; refusing import (no --replace)",
                name
            );
        }
    }

    crate::progress::enter_phase(1);

    let mut handled: Vec<String> = Vec::new();
    crate::progress::enter_phase(2);
    for (idx, name) in order.iter().enumerate() {
        if skipped.iter().any(|s| s == name) {
            handled.push(name.clone());
            crate::progress::set_fraction((idx + 1) as u64, order.len() as u64);
            continue;
        }
        let bs = &store_map[name];
        let id = bs.manifest.id.clone();
        let archive_sha256 = bs.manifest.archive_sha256.clone();
        let entry = bs.manifest.entry.clone();
        let plan = bs.manifest.plan.clone();

        let stores_root = stores(paths);
        std::fs::create_dir_all(&stores_root)?;
        let staging = tempfile::Builder::new()
            .prefix(".portalis-bundle-stage-")
            .tempdir_in(&stores_root)?;
        crate::archive::copy_tree(&bs.dir, &staging.path().join("root"))?;
        crate::elf::ensure_compatible_tree(&staging.path().join("root"))?;
        crate::store::root::validate_store_tree(&staging.path().join("root"))?;

        crate::store::install::publish_store(
            paths,
            &staging,
            id.clone(),
            archive_sha256,
            plan,
            entry,
            lock,
        )
        .with_context(|| {
            let remaining: Vec<String> = order.iter().skip(handled.len() + 1).cloned().collect();
            format!(
                "publishing store {} ({}) failed; handled {:?}, remaining {:?}",
                name, id, handled, remaining
            )
        })?;
        handled.push(name.clone());
        crate::util::note(&format!("imported store {} ({})", name, id));
    }

    crate::progress::enter_phase(3);

    let preferred: Vec<(String, String)> = order
        .iter()
        .map(|name| {
            let id = store_map
                .get(name)
                .map(|bs| bs.manifest.id.clone())
                .unwrap_or_default();
            (name.clone(), id)
        })
        .collect();
    crate::profile::sync_after_store_change_with(paths, &preferred, lock)?;
    crate::progress::enter_phase(4);
    progress.finish();
    Ok(())
}
