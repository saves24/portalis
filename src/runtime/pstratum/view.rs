//! Host-view path merge for fixed-path software resources.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::{CString, OsStr};
use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const MERGED_DIRS: [&str; 8] = ["etc", "usr", "lib", "lib64", "bin", "sbin", "opt", "srv"];

fn ensure_view_privilege(euid: u32) -> Result<()> {
    if euid != 0 {
        bail!(
            "non-root pstratum cannot establish the store host view; refusing to execute without a store view"
        );
    }
    Ok(())
}

fn validate_view_paths(base: &Path, dir: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let ancestors: Vec<&Path> = base.ancestors().collect();
    for ancestor in ancestors.into_iter().rev() {
        let metadata = match fs::symlink_metadata(ancestor) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting {}", ancestor.display()))
            }
        };
        if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
            bail!(
                "view base ancestor is not a real directory: {}",
                ancestor.display()
            );
        }
        if !super::config::owner_allowed(metadata.uid()) {
            bail!(
                "view base ancestor must be root-owned: {}",
                ancestor.display()
            );
        }
        if metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0 {
            bail!("view base ancestor is writable: {}", ancestor.display());
        }
    }
    let metadata =
        fs::symlink_metadata(dir).with_context(|| format!("inspecting view {}", dir.display()))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        bail!("shared view path {} is not a real directory", dir.display());
    }
    if !super::config::owner_allowed(metadata.uid()) || metadata.mode() & 0o022 != 0 {
        bail!(
            "shared view path {} must be root-owned and not writable",
            dir.display()
        );
    }
    Ok(())
}

fn validate_mount_declarations(dir: &Path, state: &SharedViewState) -> Result<()> {
    if state.mounts.is_empty() {
        bail!("shared view {} has no mounts", dir.display());
    }
    for mount in &state.mounts {
        let valid_name = MERGED_DIRS.contains(&mount.name.as_str()) || mount.name == "var";
        if !valid_name {
            bail!(
                "shared view {} has an invalid mount name {:?}",
                dir.display(),
                mount.name
            );
        }
        let expected = format!("/{}", mount.name);
        let host_path = Path::new("/").join(&mount.name);
        let host_target = host_target(&host_path);
        if mount.destination != expected
            && host_target.as_deref() != Some(Path::new(&mount.destination))
        {
            bail!(
                "shared view {} has an invalid destination {:?}",
                dir.display(),
                mount.destination
            );
        }
        let source = dir.join(&mount.name);
        if source.parent() != Some(dir) || !is_mountpoint(&source) {
            bail!("shared view mount {} is missing", source.display());
        }
    }
    Ok(())
}

fn validate_shared_view(root: &Path) -> Result<Option<SharedViewState>> {
    let dir = crate::protocol::store_view_dir(root);
    let metadata = match fs::symlink_metadata(&dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting view {}", dir.display()))
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("shared view path {} is not a real directory", dir.display());
    }
    validate_view_paths(&crate::protocol::view_base(), &dir)?;
    let state = read_view_state(&dir)?;
    let root_text = fs::canonicalize(root)
        .map(|path| path.to_string_lossy().to_string())
        .unwrap_or_else(|_| root.to_string_lossy().to_string());
    if state.store_root != root_text {
        bail!(
            "shared view {} belongs to a different store than {}",
            dir.display(),
            root.display()
        );
    }
    let expected_ids: Vec<String> = resolve_dependency_layers(root)?
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    if state.dependency_layers != expected_ids {
        bail!(
            "shared view {} dependency layers do not match the store manifest",
            dir.display()
        );
    }
    validate_mount_declarations(&dir, &state)?;
    Ok(Some(state))
}

fn destination_matches(source: &Path, destination: &Path) -> bool {
    if !is_mountpoint(destination) {
        return false;
    }
    match (fs::metadata(source), fs::metadata(destination)) {
        (Ok(source_meta), Ok(destination_meta)) => {
            source_meta.dev() == destination_meta.dev()
                && source_meta.ino() == destination_meta.ino()
        }
        _ => false,
    }
}

fn prepared_view_mounts(source: &Path, destination: &str) -> bool {
    let Ok(text) = fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    text.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.len() > 4 && fields[4] == destination && Path::new(fields[3]) == source
    })
}

fn verify_non_root_view(root: &Path) -> Result<()> {
    let view = crate::protocol::store_view_dir(root);
    for name in MERGED_DIRS {
        let store = root.join(name);
        if fs::symlink_metadata(&store)
            .map(|metadata| !metadata.file_type().is_symlink() && metadata.is_dir())
            .unwrap_or(false)
        {
            let host = Path::new("/").join(name);
            let destination = host_target(&host)
                .map(|path| path.to_string_lossy().to_string())
                .unwrap_or_else(|| host.to_string_lossy().to_string());
            if !prepared_view_mounts(&view.join(name), &destination) {
                bail!(
                    "non-root service requires a prepared store view for {destination}; integrate the unit through Portalis"
                );
            }
        }
    }
    let store_var = root.join("var");
    if fs::symlink_metadata(&store_var)
        .map(|metadata| !metadata.file_type().is_symlink() && metadata.is_dir())
        .unwrap_or(false)
        && !prepared_view_mounts(&view.join("var"), "/var")
    {
        bail!("non-root service requires a prepared store view for /var; integrate the unit through Portalis");
    }
    Ok(())
}

pub(crate) fn select_and_prepare(root: &Path) -> Result<()> {
    if super::config::user_scope() {
        return Ok(());
    }
    let root = fs::canonicalize(root)
        .with_context(|| format!("resolving store root {}", root.display()))?;
    if unsafe { libc::geteuid() } != 0 {
        if !store_has_view_mounts(&root) {
            return Ok(());
        }
        return verify_non_root_view(&root);
    }
    let Some(state) = validate_shared_view(&root)? else {
        return apply(&root);
    };
    let dir = crate::protocol::store_view_dir(&root);
    let bound: Vec<bool> = state
        .mounts
        .iter()
        .map(|mount| destination_matches(&dir.join(&mount.name), Path::new(&mount.destination)))
        .collect();
    if bound.iter().all(|value| *value) {
        return verify_prepared(&root);
    }
    if bound.iter().any(|value| *value) {
        bail!(
            "prepared shared Store view for {} is only partially bound; refusing a mixed view state",
            root.display()
        );
    }
    match apply(&root) {
        Ok(()) => Ok(()),
        Err(error) => bail!(
            "prepared shared Store view for {} exists but is not bound for this service, and inline view creation failed: {error:#}",
            root.display()
        ),
    }
}

fn store_has_view_mounts(root: &Path) -> bool {
    let has_merged = MERGED_DIRS.iter().any(|name| {
        let store = root.join(name);
        fs::symlink_metadata(&store)
            .map(|metadata| !metadata.file_type().is_symlink() && metadata.is_dir())
            .unwrap_or(false)
    });
    let has_var = fs::symlink_metadata(root.join("var"))
        .map(|metadata| !metadata.file_type().is_symlink() && metadata.is_dir())
        .unwrap_or(false);
    has_merged || has_var
}

pub(crate) fn ensure_private_mount_namespace() -> Result<()> {
    ensure_view_privilege(unsafe { libc::geteuid() })?;
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        let error = std::io::Error::last_os_error();
        bail!(
            "{}",
            crate::lsm::explain_failure("creating a private mount namespace", &error)
        );
    }
    let slash = CString::new("/").expect("static path");
    if unsafe {
        libc::mount(
            std::ptr::null(),
            slash.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        let error = std::io::Error::last_os_error();
        bail!(
            "{}",
            crate::lsm::explain_failure("making the mount namespace private", &error)
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
struct DependencyLayerRef {
    store_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
enum LayerEntryKind {
    File { sha256: String },
    Directory,
    Symlink { target: String },
}

#[derive(Debug, Clone, Deserialize)]
struct LayerPlanEntry {
    target: String,
    #[serde(default)]
    mode: u32,
    kind: LayerEntryKind,
}

#[derive(Debug, Clone, Deserialize)]
struct LayerPlan {
    #[serde(default)]
    entries: Vec<LayerPlanEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct LayerManifest {
    #[serde(default)]
    id: String,
    #[serde(default)]
    dependency_layers: Vec<DependencyLayerRef>,
    #[serde(default)]
    plan: Option<LayerPlan>,
}

fn read_layer_manifest(root: &Path) -> Result<Option<LayerManifest>> {
    let path = root.join("manifest.json");
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("inspecting {}", path.display())),
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        bail!("store manifest is not a regular file: {}", path.display());
    }
    if !super::config::owner_allowed(metadata.uid()) || metadata.mode() & 0o022 != 0 {
        bail!(
            "store manifest must be owned by the scope owner and not group/other writable: {}",
            path.display()
        );
    }
    if metadata.len() > 64 * 1024 * 1024 {
        bail!("store manifest is too large: {}", path.display());
    }
    let body = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&body).with_context(|| format!("parsing {}", path.display()))
}

fn validate_dependency_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.chars().any(|character| {
            character.is_control()
                || !(character.is_ascii_alphanumeric()
                    || matches!(character, '.' | '-' | '_' | '@'))
        })
    {
        bail!("invalid dependency layer store id: {id:?}");
    }
    Ok(())
}

fn validate_layer_root(path: &Path, id: &str) -> Result<PathBuf> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting dependency layer {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        bail!(
            "dependency layer is not a real directory: {}",
            path.display()
        );
    }
    if !super::config::owner_allowed(metadata.uid()) || metadata.mode() & 0o022 != 0 {
        bail!(
            "dependency layer must be owned by the scope owner and not writable: {}",
            path.display()
        );
    }
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("resolving dependency layer {}", path.display()))?;
    let base = super::config::store_base()?;
    let archive = super::config::archive_store_base();
    let allowed = [&base, &archive].iter().any(|allowed| {
        fs::canonicalize(allowed)
            .ok()
            .is_some_and(|base| canonical.starts_with(base))
    });
    if !allowed {
        bail!(
            "dependency layer {} is outside the Portalis store directories",
            path.display()
        );
    }
    let manifest = read_layer_manifest(&canonical)?.ok_or_else(|| {
        anyhow::anyhow!(
            "dependency layer {} has no manifest.json",
            canonical.display()
        )
    })?;
    if manifest.id != id {
        bail!(
            "dependency layer {} manifest id {:?} does not match {:?}",
            canonical.display(),
            manifest.id,
            id
        );
    }
    Ok(canonical)
}

fn find_store_by_id(id: &str) -> Result<PathBuf> {
    let bases = [
        super::config::store_base()?,
        super::config::archive_store_base(),
    ];
    for base in &bases {
        let Ok(groups) = fs::read_dir(base) else {
            continue;
        };
        for group in groups {
            let group = group?;
            if !group.file_type()?.is_dir() || group.file_type()?.is_symlink() {
                continue;
            }
            let Ok(versions) = fs::read_dir(group.path()) else {
                continue;
            };
            for version in versions {
                let version = version?;
                if !version.file_type()?.is_dir() || version.file_type()?.is_symlink() {
                    continue;
                }
                let path = version.path();
                let Ok(Some(manifest)) = read_layer_manifest(&path) else {
                    continue;
                };
                if manifest.id == id {
                    return validate_layer_root(&path, id);
                }
            }
        }
    }
    bail!("dependency layer store does not exist: {id}");
}

fn resolve_dependency_layers(root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let app_manifest = read_layer_manifest(root)?;
    let mut result = Vec::new();
    let Some(app_manifest) = app_manifest else {
        return Ok(result);
    };
    if app_manifest.dependency_layers.is_empty() {
        return Ok(result);
    }
    let app_id = app_manifest.id.clone();
    let mut visiting = std::collections::BTreeSet::new();
    let mut visited = std::collections::BTreeSet::new();
    fn visit(
        id: &str,
        app_id: &str,
        result: &mut Vec<(String, PathBuf)>,
        visiting: &mut std::collections::BTreeSet<String>,
        visited: &mut std::collections::BTreeSet<String>,
    ) -> Result<()> {
        validate_dependency_id(id)?;
        if id == app_id {
            bail!("dependency layer cycle references application store {id}");
        }
        if visited.contains(id) {
            return Ok(());
        }
        if !visiting.insert(id.to_string()) {
            bail!("dependency layer cycle detected at {id}");
        }
        let path = find_store_by_id(id)?;
        let manifest = read_layer_manifest(&path)?
            .ok_or_else(|| anyhow::anyhow!("dependency layer {id} has no manifest.json"))?;
        if manifest.id != id {
            bail!("dependency layer manifest id does not match {id}");
        }
        result.push((id.to_string(), path));
        for child in &manifest.dependency_layers {
            visit(&child.store_id, app_id, result, visiting, visited)?;
        }
        visiting.remove(id);
        visited.insert(id.to_string());
        Ok(())
    }
    for layer in &app_manifest.dependency_layers {
        visit(
            &layer.store_id,
            &app_id,
            &mut result,
            &mut visiting,
            &mut visited,
        )?;
    }
    validate_layer_conflicts(&app_manifest, &result)?;
    Ok(result)
}

fn validate_layer_conflicts(
    app_manifest: &LayerManifest,
    layers: &[(String, PathBuf)],
) -> Result<()> {
    let app_targets: std::collections::BTreeSet<&str> = app_manifest
        .plan
        .as_ref()
        .into_iter()
        .flat_map(|plan| plan.entries.iter().map(|entry| entry.target.as_str()))
        .collect();
    let mut seen: std::collections::BTreeMap<String, (String, LayerEntryKind, u32)> =
        std::collections::BTreeMap::new();
    for (id, root) in layers {
        let manifest = read_layer_manifest(root)?
            .ok_or_else(|| anyhow::anyhow!("dependency layer {id} has no manifest.json"))?;
        let Some(plan) = manifest.plan else {
            continue;
        };
        for entry in plan.entries {
            if app_targets.contains(entry.target.as_str()) {
                continue;
            }
            if let Some((other, kind, mode)) = seen.get(&entry.target) {
                if kind != &entry.kind || *mode != entry.mode {
                    bail!(
                        "dependency layers {other} and {id} conflict on {} without an application override",
                        entry.target
                    );
                }
            } else {
                seen.insert(entry.target, (id.clone(), entry.kind, entry.mode));
            }
        }
    }
    Ok(())
}

pub(crate) fn dependency_layer_roots(root: &Path) -> Result<Vec<PathBuf>> {
    Ok(resolve_dependency_layers(root)?
        .into_iter()
        .map(|(_, path)| path)
        .collect())
}

fn real_layer_directory(path: &Path) -> Option<PathBuf> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
        return None;
    }
    Some(path.to_path_buf())
}

fn layer_directory_paths(
    root: &Path,
    dependency_layers: &[(String, PathBuf)],
    name: &str,
) -> Vec<PathBuf> {
    let mut layers = Vec::new();
    if let Some(path) = real_layer_directory(&root.join(name)) {
        layers.push(path);
    }
    for (_, dependency) in dependency_layers {
        if let Some(path) = real_layer_directory(&dependency.join(name)) {
            layers.push(path);
        }
    }
    layers
}

fn validate_overlay_path(value: &str) -> Result<()> {
    if value.contains([':', ',', '\\', '\n']) {
        bail!("cannot build an overlay path containing overlay separators");
    }
    Ok(())
}

fn overlay_option_bytes(lower: &str) -> Result<CString> {
    const MAX_OVERLAY_OPTION_BYTES: usize = 3800;
    if lower.len() > MAX_OVERLAY_OPTION_BYTES {
        bail!(
            "overlay lowerdir option is too long ({} bytes, limit {MAX_OVERLAY_OPTION_BYTES})",
            lower.len()
        );
    }
    CString::new(lower).context("building overlay mount options")
}

pub(crate) fn apply(root: &Path) -> Result<()> {
    if !store_has_view_mounts(root) {
        return Ok(());
    }
    ensure_view_privilege(unsafe { libc::geteuid() })?;
    let dependency_layers = resolve_dependency_layers(root)?;
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        let error = std::io::Error::last_os_error();
        anyhow::bail!(
            "{}",
            crate::lsm::explain_failure(
                "creating a mount namespace for the host-view path merge",
                &error
            )
        );
    }
    let slash = CString::new("/").expect("static path");
    if unsafe {
        libc::mount(
            std::ptr::null(),
            slash.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        let error = std::io::Error::last_os_error();
        anyhow::bail!(
            "{}",
            crate::lsm::explain_failure("making the mount namespace private", &error)
        );
    }
    if apply_existing_shared_view(root, &dependency_layers)? {
        return Ok(());
    }
    for name in MERGED_DIRS {
        let layers = layer_directory_paths(root, &dependency_layers, name);
        if layers.is_empty() {
            continue;
        }
        let host = Path::new("/").join(name);
        let Some(target) = host_target(&host) else {
            continue;
        };
        mount_overlay_at(&layers, &host, &target)?;
    }
    let store_var = root.join("var");
    let host_var = Path::new("/var");
    if let Ok(metadata) = std::fs::symlink_metadata(&store_var) {
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("refusing a symlinked or non-directory store /var");
        }
        if host_var.is_dir()
            && !std::fs::symlink_metadata(host_var)?
                .file_type()
                .is_symlink()
        {
            let workdir = create_workdir(root)?;
            let mut dep_vars = Vec::new();
            for (_, dependency) in &dependency_layers {
                if let Some(path) = real_layer_directory(&dependency.join("var")) {
                    dep_vars.push(path);
                }
            }
            mount_writable_overlay_at(&store_var, &dep_vars, host_var, &workdir, host_var)?;
        }
    }
    Ok(())
}

fn apply_existing_shared_view(
    root: &Path,
    dependency_layers: &[(String, PathBuf)],
) -> Result<bool> {
    let dir = crate::protocol::store_view_dir(root);
    if validate_view_paths(&crate::protocol::view_base(), &dir).is_err() {
        return Ok(false);
    }
    let Ok(state) = read_view_state(&dir) else {
        return Ok(false);
    };
    if validate_mount_declarations(&dir, &state).is_err() {
        return Ok(false);
    }
    let root_text = fs::canonicalize(root)
        .map(|path| path.to_string_lossy().to_string())
        .unwrap_or_else(|_| root.to_string_lossy().to_string());
    let expected_ids: Vec<String> = dependency_layers.iter().map(|(id, _)| id.clone()).collect();
    if state.store_root != root_text
        || state.mounts.is_empty()
        || state.dependency_layers != expected_ids
    {
        return Ok(false);
    }
    let mut mounts = Vec::new();
    for mount in &state.mounts {
        let source = dir.join(&mount.name);
        if !is_mountpoint(&source) {
            return Ok(false);
        }
        mounts.push((
            mount.name.clone(),
            source,
            PathBuf::from(&mount.destination),
        ));
    }
    for (name, source, destination) in mounts {
        let source_c = CString::new(source.to_string_lossy().as_bytes())?;
        let destination_c = CString::new(destination.to_string_lossy().as_bytes())?;
        if unsafe {
            libc::mount(
                source_c.as_ptr(),
                destination_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                std::ptr::null(),
            )
        } != 0
        {
            bail!(
                "binding existing shared view {} to {}: {}",
                source.display(),
                destination.display(),
                std::io::Error::last_os_error()
            );
        }
        if name != "var"
            && unsafe {
                libc::mount(
                    std::ptr::null(),
                    destination_c.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND
                        | libc::MS_REMOUNT
                        | libc::MS_RDONLY
                        | libc::MS_NOSUID
                        | libc::MS_NODEV,
                    std::ptr::null(),
                )
            } != 0
        {
            bail!(
                "making shared view destination {} read-only: {}",
                destination.display(),
                std::io::Error::last_os_error()
            );
        }
    }
    Ok(true)
}

fn create_workdir(root: &Path) -> Result<PathBuf> {
    let base = work_base(root)?;
    let current = std::process::id();
    if let Ok(entries) = std::fs::read_dir(&base) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().into_string().ok() else {
                continue;
            };
            let Some(pid) = name.strip_prefix(".pstratum-work-") else {
                continue;
            };
            let Ok(pid) = pid.parse::<u32>() else {
                continue;
            };
            if pid != current && !Path::new("/proc").join(pid.to_string()).exists() {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
    let workdir = base.join(format!(".pstratum-work-{current}"));
    std::fs::create_dir_all(&workdir)
        .with_context(|| format!("creating overlay work directory {}", workdir.display()))?;
    Ok(workdir)
}

fn work_base(root: &Path) -> Result<PathBuf> {
    if let Some(stores) = root
        .ancestors()
        .find(|path| path.file_name() == Some(OsStr::new("stores")))
    {
        if let Some(parent) = stores.parent() {
            let runtime = parent.join("runtime");
            if runtime.is_dir() {
                return Ok(runtime);
            }
        }
    }
    root.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| anyhow::anyhow!("store root has no parent for overlay work directory"))
}

fn mount_writable_overlay_at(
    store: &Path,
    dependency_layers: &[PathBuf],
    host: &Path,
    workdir: &Path,
    target: &Path,
) -> Result<()> {
    let store = store
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("store path is not UTF-8"))?;
    let host = host
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("host path is not UTF-8"))?;
    let workdir = workdir
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("work directory path is not UTF-8"))?;
    let target = target
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("view target path is not UTF-8"))?;
    let mut lower = Vec::new();
    for layer in dependency_layers {
        let layer = layer
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("dependency layer path is not UTF-8"))?;
        validate_overlay_path(layer)?;
        lower.push(layer.to_string());
    }
    validate_overlay_path(host)?;
    lower.push(host.to_string());
    let lower = lower.join(":");
    validate_overlay_path(store)?;
    validate_overlay_path(workdir)?;
    validate_overlay_path(target)?;
    let options = overlay_option_bytes(&format!(
        "lowerdir={lower},upperdir={store},workdir={workdir}"
    ))?;
    let source = CString::new("overlay").expect("static source");
    let target = CString::new(target).context("building overlay target")?;
    let fstype = CString::new("overlay").expect("static fstype");
    if unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            options.as_ptr().cast(),
        )
    } != 0
    {
        let error = std::io::Error::last_os_error();
        anyhow::bail!(
            "{}",
            crate::lsm::explain_failure(
                &format!(
                    "mounting store writable view at {}",
                    target.to_str().unwrap_or("?")
                ),
                &error
            )
        );
    }
    Ok(())
}

fn host_target(host: &Path) -> Option<PathBuf> {
    let metadata = std::fs::symlink_metadata(host).ok()?;
    if metadata.file_type().is_symlink() {
        let resolved = std::fs::canonicalize(host).ok()?;
        return resolved.is_dir().then_some(resolved);
    }
    metadata.is_dir().then(|| host.to_path_buf())
}

fn mount_overlay_at(layers: &[PathBuf], host: &Path, target: &Path) -> Result<()> {
    let host = host
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("host path is not UTF-8"))?;
    let target = target
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("view target path is not UTF-8"))?;
    let mut lower = Vec::new();
    for layer in layers {
        let layer = layer
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("store path is not UTF-8"))?;
        validate_overlay_path(layer)?;
        lower.push(layer.to_string());
    }
    validate_overlay_path(host)?;
    lower.push(host.to_string());
    let options = overlay_option_bytes(&format!("lowerdir={}", lower.join(":")))?;
    let source = CString::new("overlay").expect("static source");
    let target = CString::new(target).context("building overlay target")?;
    let fstype = CString::new("overlay").expect("static fstype");
    if unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
            options.as_ptr().cast(),
        )
    } != 0
    {
        let error = std::io::Error::last_os_error();
        anyhow::bail!(
            "{}",
            crate::lsm::explain_failure(
                &format!(
                    "mounting store path view at {}",
                    target.to_str().unwrap_or("?")
                ),
                &error
            )
        );
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SharedViewState {
    store_root: String,
    mounts: Vec<SharedViewMount>,
    #[serde(default)]
    dependency_layers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SharedViewMount {
    name: String,
    destination: String,
}

const VIEW_STATE_FILE: &str = ".portalis-view.json";

struct ViewLock {
    file: fs::File,
}

impl ViewLock {
    fn acquire(base: &Path, key: &str) -> Result<Self> {
        let path = base.join(format!(".{key}.lock"));
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .with_context(|| format!("opening view lock {}", path.display()))?;
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file() || !super::config::owner_allowed(metadata.uid()) {
            bail!(
                "view lock {} is not a root-owned regular file",
                path.display()
            );
        }
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            bail!(
                "locking view lock {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
        Ok(Self { file })
    }
}

impl Drop for ViewLock {
    fn drop(&mut self) {
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn view_base_checked() -> Result<PathBuf> {
    let base = crate::protocol::view_base();
    if let Ok(metadata) = fs::symlink_metadata(&base) {
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("view base {} is not a real directory", base.display());
        }
        if !super::config::owner_allowed(metadata.uid()) || metadata.mode() & 0o022 != 0 {
            bail!(
                "view base {} must be root-owned and not group/other writable",
                base.display()
            );
        }
    } else {
        if let Some(parent) = base.parent() {
            fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        fs::create_dir_all(&base).with_context(|| format!("creating {}", base.display()))?;
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755))?;
    }
    Ok(base)
}

fn view_dir_for_canonical(root: &Path, base: &Path) -> PathBuf {
    base.join(crate::protocol::store_view_key(root))
}

fn read_view_state(dir: &Path) -> Result<SharedViewState> {
    let path = dir.join(VIEW_STATE_FILE);
    let metadata = fs::symlink_metadata(&path)
        .with_context(|| format!("reading view state {}", path.display()))?;
    if metadata.file_type().is_symlink()
        || !metadata.file_type().is_file()
        || !super::config::owner_allowed(metadata.uid())
        || metadata.mode() & 0o022 != 0
    {
        bail!(
            "view state {} is not a root-owned regular file",
            path.display()
        );
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .with_context(|| format!("reading {}", path.display()))?;
    let mut body = Vec::new();
    use std::io::Read;
    file.take(1024 * 1024 + 1)
        .read_to_end(&mut body)
        .with_context(|| format!("reading {}", path.display()))?;
    if body.len() > 1024 * 1024 {
        bail!("view state {} is too large", path.display());
    }
    serde_json::from_slice(&body).with_context(|| format!("parsing {}", path.display()))
}

fn write_view_state(dir: &Path, state: &SharedViewState) -> Result<()> {
    let temporary = dir.join(format!("{VIEW_STATE_FILE}.tmp"));
    let body = serde_json::to_vec_pretty(state).context("serializing the view state")?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)
        .with_context(|| format!("creating {}", temporary.display()))?;
    file.write_all(&body)?;
    file.sync_all()?;
    fs::rename(&temporary, dir.join(VIEW_STATE_FILE))
        .with_context(|| format!("publishing view state in {}", dir.display()))?;
    Ok(())
}

fn mounts_under(dir: &Path) -> Result<Vec<PathBuf>> {
    let text =
        fs::read_to_string("/proc/self/mountinfo").context("reading /proc/self/mountinfo")?;
    let prefix = format!("{}/", dir.to_string_lossy());
    let mut points = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let _mount_id = fields.next();
        let _parent = fields.next();
        let _major_minor = fields.next();
        let _root = fields.next();
        let Some(point) = fields.next() else {
            continue;
        };
        if point == dir.to_string_lossy() || point.starts_with(&prefix) {
            points.push(PathBuf::from(point));
        }
    }
    points.sort_by_key(|path| std::cmp::Reverse(path.as_os_str().len()));
    points.dedup();
    Ok(points)
}

fn is_mountpoint(path: &Path) -> bool {
    mounts_under(path)
        .map(|points| points.iter().any(|point| point == path))
        .unwrap_or(false)
}

fn unmount_view_mounts(dir: &Path) -> Result<()> {
    for point in mounts_under(dir)? {
        let c = CString::new(point.to_string_lossy().as_bytes())?;
        if unsafe { libc::umount2(c.as_ptr(), 0) } != 0 {
            let error = std::io::Error::last_os_error();
            bail!("unmounting view mount {}: {error}", point.display());
        }
    }
    Ok(())
}

fn shared_workdir(root: &Path, key: &str) -> Result<PathBuf> {
    let base = work_base(root)?;
    if !base.is_dir() {
        fs::create_dir_all(&base)
            .with_context(|| format!("creating view work base {}", base.display()))?;
    }
    Ok(base.join(format!(".pstratum-view-work-{key}")))
}

fn release_view_locked(root: &Path, dir: &Path) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let metadata = fs::symlink_metadata(dir)
        .with_context(|| format!("inspecting view directory {}", dir.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("view path {} is not a real directory", dir.display());
    }
    unmount_view_mounts(dir)?;
    let workdir = shared_workdir(root, &crate::protocol::store_view_key(root))?;
    if workdir.exists() {
        let _ = fs::remove_dir_all(&workdir);
    }
    fs::remove_dir_all(dir)
        .with_context(|| format!("removing view directory {}", dir.display()))?;
    Ok(())
}

pub(crate) fn ensure_shared(root: &Path) -> Result<()> {
    ensure_view_privilege(unsafe { libc::geteuid() })?;
    let root = fs::canonicalize(root)
        .with_context(|| format!("resolving store root {}", root.display()))?;
    if !root.is_dir() {
        bail!("store root is not a directory: {}", root.display());
    }
    let stores = super::config::store_base()?;
    let archives = super::config::archive_store_base();
    let stores_canonical = fs::canonicalize(&stores).unwrap_or(stores);
    let archives_canonical = fs::canonicalize(&archives).unwrap_or(archives);
    if !root.starts_with(&stores_canonical) && !root.starts_with(&archives_canonical) {
        bail!(
            "store root {} is outside the Portalis store directories",
            root.display()
        );
    }
    let dependency_layers = resolve_dependency_layers(&root)?;
    let dependency_ids: Vec<String> = dependency_layers.iter().map(|(id, _)| id.clone()).collect();
    let base = view_base_checked()?;
    let key = crate::protocol::store_view_key(&root);
    let _lock = ViewLock::acquire(&base, &key)?;
    let dir = view_dir_for_canonical(&root, &base);
    if dir.exists() {
        if let Ok(state) = read_view_state(&dir) {
            let root_text = root.to_string_lossy().to_string();
            if state.store_root == root_text
                && state.dependency_layers == dependency_ids
                && state
                    .mounts
                    .iter()
                    .all(|mount| is_mountpoint(&dir.join(&mount.name)))
            {
                return Ok(());
            }
        }
        release_view_locked(&root, &dir)?;
    }
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::create_dir(&dir).with_context(|| format!("creating view directory {}", dir.display()))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let result = (|| -> Result<()> {
        let dir_c = CString::new(dir.to_string_lossy().as_bytes())?;
        if unsafe {
            libc::mount(
                dir_c.as_ptr(),
                dir_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            )
        } != 0
        {
            bail!(
                "bind-mounting view root {}: {}",
                dir.display(),
                std::io::Error::last_os_error()
            );
        }
        if unsafe {
            libc::mount(
                std::ptr::null(),
                dir_c.as_ptr(),
                std::ptr::null(),
                libc::MS_PRIVATE | libc::MS_REC,
                std::ptr::null(),
            )
        } != 0
        {
            bail!(
                "making view root private {}: {}",
                dir.display(),
                std::io::Error::last_os_error()
            );
        }
        let workdir = shared_workdir(&root, &key)?;
        if workdir.exists() {
            fs::remove_dir_all(&workdir)?;
        }
        fs::create_dir(&workdir)
            .with_context(|| format!("creating view work directory {}", workdir.display()))?;
        fs::set_permissions(&workdir, fs::Permissions::from_mode(0o700))?;
        let mut mounts = Vec::new();
        for name in MERGED_DIRS {
            let layers = layer_directory_paths(&root, &dependency_layers, name);
            if layers.is_empty() {
                continue;
            }
            let host = Path::new("/").join(name);
            let Some(target) = host_target(&host) else {
                continue;
            };
            let view_target = dir.join(name);
            fs::create_dir(&view_target)?;
            fs::set_permissions(&view_target, fs::Permissions::from_mode(0o700))?;
            mount_overlay_at(&layers, &target, &view_target)?;
            mounts.push(SharedViewMount {
                name: name.to_string(),
                destination: target.to_string_lossy().to_string(),
            });
        }
        let store_var = root.join("var");
        let host_var = Path::new("/var");
        if let Ok(metadata) = fs::symlink_metadata(&store_var) {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!("refusing a symlinked or non-directory store /var");
            }
            if host_var.is_dir() && !fs::symlink_metadata(host_var)?.file_type().is_symlink() {
                let view_target = dir.join("var");
                fs::create_dir(&view_target)?;
                fs::set_permissions(&view_target, fs::Permissions::from_mode(0o700))?;
                let mut dep_vars = Vec::new();
                for (_, dependency) in &dependency_layers {
                    if let Some(path) = real_layer_directory(&dependency.join("var")) {
                        dep_vars.push(path);
                    }
                }
                mount_writable_overlay_at(&store_var, &dep_vars, host_var, &workdir, &view_target)?;
                mounts.push(SharedViewMount {
                    name: "var".to_string(),
                    destination: "/var".to_string(),
                });
            }
        }
        write_view_state(
            &dir,
            &SharedViewState {
                store_root: root.to_string_lossy().to_string(),
                mounts,
                dependency_layers: dependency_ids,
            },
        )
    })();
    if let Err(error) = result {
        let _ = release_view_locked(&root, &dir);
        return Err(error);
    }
    Ok(())
}

pub(crate) fn release_shared(root: &Path) -> Result<()> {
    ensure_view_privilege(unsafe { libc::geteuid() })?;
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let base = crate::protocol::view_base();
    if !base.is_dir() {
        return Ok(());
    }
    let key = crate::protocol::store_view_key(&root);
    let _lock = ViewLock::acquire(&base, &key)?;
    let dir = view_dir_for_canonical(&root, &base);
    release_view_locked(&root, &dir)
}

pub(crate) fn verify_prepared(root: &Path) -> Result<()> {
    ensure_view_privilege(unsafe { libc::geteuid() })?;
    let root = fs::canonicalize(root)
        .with_context(|| format!("resolving store root {}", root.display()))?;
    let dir = crate::protocol::store_view_dir(&root);
    let state = read_view_state(&dir)?;
    if state.store_root != root.to_string_lossy() {
        bail!(
            "prepared store view does not match store root {}",
            root.display()
        );
    }
    let expected_ids: Vec<String> = resolve_dependency_layers(&root)?
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    if state.dependency_layers != expected_ids {
        bail!("prepared store view dependency layers do not match the store manifest");
    }
    if state.mounts.is_empty() {
        bail!("prepared store view {} has no mounts", dir.display());
    }
    for mount in &state.mounts {
        let source = dir.join(&mount.name);
        let destination = Path::new(&mount.destination);
        if !is_mountpoint(destination) {
            bail!(
                "prepared store view destination {} is not mounted",
                destination.display()
            );
        }
        let source_meta = fs::metadata(&source)
            .with_context(|| format!("reading view source {}", source.display()))?;
        let destination_meta = fs::metadata(destination)
            .with_context(|| format!("reading view destination {}", destination.display()))?;
        if source_meta.dev() != destination_meta.dev()
            || source_meta.ino() != destination_meta.ino()
        {
            bail!(
                "prepared store view destination {} does not reference {}",
                destination.display(),
                source.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod host_target_tests;
#[cfg(test)]
mod shared_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod view_privilege_tests;
