//! File-kind reconciliation, compatibility links and rootfs mapping.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub(super) fn reconcile_file_kind(
    path: &Path,
    _target: &str,
) -> Result<crate::store::plan::PlanEntryKind> {
    let sha256 = crate::util::sha256_file(path)?;
    Ok(crate::store::plan::PlanEntryKind::File { sha256 })
}

pub(crate) fn reconcile_plan(
    plan: &mut crate::store::plan::StorePlan,
    stage_root: &Path,
) -> Result<()> {
    let mut paths = Vec::new();
    collect_paths(stage_root, stage_root, &mut paths)?;
    paths.sort();
    let existing_targets: std::collections::BTreeSet<String> =
        paths.iter().map(|(target, _)| target.clone()).collect();
    plan.entries
        .retain(|entry| existing_targets.contains(&entry.target));
    let mut owners = std::collections::BTreeMap::new();
    let mut inode_groups: std::collections::BTreeMap<(u64, u64), Vec<String>> =
        std::collections::BTreeMap::new();
    for (target, path) in &paths {
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("inspecting lifecycle output {}", path.display()))?;
        owners.insert(
            target.clone(),
            (metadata.uid(), metadata.gid(), metadata.mtime() as u32),
        );
        if metadata.file_type().is_file() {
            inode_groups
                .entry((metadata.dev(), metadata.ino()))
                .or_default()
                .push(target.clone());
        }
    }
    let mut hardlinks = std::collections::BTreeMap::new();
    for group in inode_groups.values() {
        if group.len() < 2 {
            continue;
        }
        let representative = group.iter().min().cloned().unwrap_or_default();
        for alias in group {
            if alias != &representative {
                hardlinks.insert(alias.clone(), representative.clone());
            }
        }
    }
    plan.owners = owners;
    plan.hardlinks = hardlinks;
    for (target, path) in paths {
        if target == "/manifest.json" {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspecting lifecycle output {}", path.display()))?;
        let raw_mode = if metadata.file_type().is_symlink() {
            0o777
        } else {
            metadata.permissions().mode() & 0o7777
        };
        let special_mode = if metadata.file_type().is_symlink() {
            0
        } else {
            raw_mode & 0o6000
        };
        let mode = raw_mode & !0o6000;
        let actual_capability = if metadata.file_type().is_file() {
            match crate::file_capability::inspect_regular_path(&path) {
                crate::file_capability::FileCapabilityState::Absent => None,
                crate::file_capability::FileCapabilityState::Present { raw } => {
                    Some(crate::file_capability::encode_capability_hex(&raw))
                }
                state => bail!(
                    "lifecycle output {target}: security.capability cannot be inspected safely: {}",
                    state.description()
                ),
            }
        } else {
            None
        };
        if special_mode != 0 {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).with_context(|| {
                format!("removing privilege bits from lifecycle output {target}")
            })?;
        }
        if let Some(existing) = plan.entries.iter_mut().find(|entry| entry.target == target) {
            if special_mode != 0 {
                existing.original_mode = Some(raw_mode);
            }
            if let Some(actual_capability) = actual_capability.as_ref() {
                existing.original_capability = Some(actual_capability.clone());
            }
        }
        if metadata.file_type().is_symlink() {
            let link = fs::read_link(&path)?;
            let Some(link_text) = link.to_str() else {
                bail!("package script produced a non-UTF-8 symlink target: {target}");
            };
            crate::store::root::validate_link(&target, link_text)
                .with_context(|| format!("invalid lifecycle symlink {target}"))?;
        } else if !metadata.is_dir() && !metadata.is_file() {
            bail!(
                "package script produced an unsupported special file at {target} (mode {:o})",
                mode & 0o170000
            );
        }
        if let Some(existing) = plan.entries.iter().find(|entry| entry.target == target) {
            if metadata.file_type().is_symlink() {
                let link = fs::read_link(&path)?.to_string_lossy().to_string();
                if existing.kind
                    == (crate::store::plan::PlanEntryKind::Symlink {
                        target: link.clone(),
                    })
                    && existing.mode == mode
                {
                    continue;
                }
                let entry = crate::store::plan::PlanEntry {
                    source: path,
                    target,
                    host_path: existing.host_path.clone(),
                    package: Some(plan.metadata.name.clone()),
                    original_mode: existing
                        .original_mode
                        .or((special_mode != 0).then_some(raw_mode)),
                    original_capability: None,
                    identity: None,
                    mode,
                    kind: crate::store::plan::PlanEntryKind::Symlink { target: link },
                    origin: crate::store::plan::PlanEntryOrigin::Package,
                };
                plan.entries.retain(|item| item.target != entry.target);
                plan.insert_entry(entry)?;
            } else if metadata.is_dir() {
                if existing.kind == crate::store::plan::PlanEntryKind::Directory
                    && existing.mode == mode
                {
                    continue;
                }
                let entry = crate::store::plan::PlanEntry {
                    source: path,
                    target,
                    host_path: existing.host_path.clone(),
                    package: Some(plan.metadata.name.clone()),
                    original_mode: existing
                        .original_mode
                        .or((special_mode != 0).then_some(raw_mode)),
                    original_capability: None,
                    identity: None,
                    mode,
                    kind: crate::store::plan::PlanEntryKind::Directory,
                    origin: crate::store::plan::PlanEntryOrigin::Package,
                };
                plan.entries.retain(|item| item.target != entry.target);
                plan.insert_entry(entry)?;
            } else if metadata.is_file() {
                let kind = reconcile_file_kind(&path, &target)?;
                if existing.kind == kind && existing.mode == mode {
                    continue;
                }
                let same_kind = existing.kind == kind;
                let entry = crate::store::plan::PlanEntry {
                    source: path,
                    target,
                    host_path: existing.host_path.clone(),
                    package: Some(plan.metadata.name.clone()),
                    original_mode: existing
                        .original_mode
                        .or((special_mode != 0).then_some(raw_mode)),
                    original_capability: if same_kind {
                        existing
                            .original_capability
                            .clone()
                            .or_else(|| actual_capability.clone())
                    } else {
                        actual_capability.clone()
                    },
                    identity: None,
                    mode,
                    kind,
                    origin: crate::store::plan::PlanEntryOrigin::Package,
                };
                plan.entries.retain(|item| item.target != entry.target);
                plan.insert_entry(entry)?;
            }
            continue;
        }
        let kind = if metadata.file_type().is_symlink() {
            crate::store::plan::PlanEntryKind::Symlink {
                target: fs::read_link(&path)?.to_string_lossy().to_string(),
            }
        } else if metadata.is_dir() {
            crate::store::plan::PlanEntryKind::Directory
        } else if metadata.is_file() {
            reconcile_file_kind(&path, &target)?
        } else {
            continue;
        };
        plan.insert_entry(crate::store::plan::PlanEntry {
            source: path,
            target,
            host_path: None,
            package: Some(plan.metadata.name.clone()),
            original_mode: (special_mode != 0).then_some(raw_mode),
            original_capability: actual_capability.clone(),
            identity: None,
            mode,
            kind,
            origin: crate::store::plan::PlanEntryOrigin::Package,
        })?;
    }
    Ok(())
}

/// Copy host uid/gid/mode onto stage var directories left at default root:root 0755.
pub(super) fn align_stage_var_dirs(
    paths: &crate::paths::Paths,
    plan: &crate::store::plan::StorePlan,
    stage_root: &Path,
) -> Result<()> {
    let var_root = stage_root.join("var");
    let Ok(metadata) = fs::symlink_metadata(&var_root) else {
        return Ok(());
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Ok(());
    }
    align_var_dirs_recursive(paths, plan, &var_root, "/var")
}

fn align_var_dirs_recursive(
    paths: &crate::paths::Paths,
    plan: &crate::store::plan::StorePlan,
    dir: &Path,
    target: &str,
) -> Result<()> {
    for entry in fs::read_dir(dir)
        .with_context(|| format!("scanning lifecycle var dir {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspecting lifecycle var dir {}", path.display()))?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            continue;
        }
        let child_target = format!("{}/{}", target, entry.file_name().to_string_lossy());
        let in_plan = plan
            .entries
            .iter()
            .any(|entry| entry.target == child_target);
        if !in_plan
            && metadata.uid() == 0
            && metadata.gid() == 0
            && metadata.permissions().mode() & 0o7777 == 0o755
        {
            let host_path = paths.under_path(Path::new(&child_target));
            match fs::symlink_metadata(&host_path) {
                Ok(host_metadata)
                    if host_metadata.is_dir() && !host_metadata.file_type().is_symlink() =>
                {
                    if unsafe { libc::geteuid() } == 0 {
                        let host_uid = host_metadata.uid();
                        let host_gid = host_metadata.gid();
                        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
                            .with_context(|| format!("non-UTF-8 path {}", path.display()))?;
                        // Safety: c_path is a valid NUL-terminated CString holding the
                        // filesystem path, and uid/gid are plain integers.
                        let rc = unsafe { libc::chown(c_path.as_ptr(), host_uid, host_gid) };
                        if rc != 0 {
                            return Err(std::io::Error::last_os_error()).with_context(|| {
                                format!("chowning lifecycle var dir {}", path.display())
                            })?;
                        }
                    }
                    fs::set_permissions(
                        &path,
                        fs::Permissions::from_mode(host_metadata.permissions().mode() & 0o7777),
                    )
                    .with_context(|| format!("aligning mode of {}", path.display()))?;
                }
                _ => {}
            }
        }
        align_var_dirs_recursive(paths, plan, &path, &child_target)?;
    }
    Ok(())
}

pub(super) fn collect_paths(
    root: &Path,
    current: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        if path == root.join("manifest.json") {
            continue;
        }
        let rel = path.strip_prefix(root)?;
        let target = format!("/{}", rel.to_string_lossy());
        let metadata = fs::symlink_metadata(&path)?;
        out.push((target, path.clone()));
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            collect_paths(root, &path, out)?;
        }
    }
    Ok(())
}

pub(super) fn ensure_real_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!(
                "refusing a symlinked directory in the store root: {}",
                path.display()
            )
        }
        Ok(metadata) if !metadata.is_dir() => {
            bail!("store root entry is not a directory: {}", path.display())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
            let metadata = fs::symlink_metadata(path)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!("store root entry is not a directory: {}", path.display());
            }
            Ok(())
        }
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

pub(super) fn add_host_tool_link(
    stage_root: &Path,
    relative: &str,
    target: &str,
    links: &mut Vec<PathBuf>,
    dirs: &mut Vec<PathBuf>,
) -> Result<()> {
    let root_metadata = fs::symlink_metadata(stage_root)
        .with_context(|| format!("inspecting lifecycle stage root {}", stage_root.display()))?;
    if root_metadata.file_type().is_symlink() {
        bail!(
            "refusing lifecycle tool link through a symlinked stage root: {}",
            stage_root.display()
        );
    }
    if !root_metadata.is_dir() {
        bail!(
            "lifecycle stage root is not a directory: {}",
            stage_root.display()
        );
    }
    let relative_path = Path::new(relative);
    if relative_path.is_absolute() {
        bail!("lifecycle tool link path must be relative: {relative}");
    }
    if relative_path.as_os_str().is_empty() {
        bail!("lifecycle tool link path is empty");
    }
    if relative_path
        .components()
        .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        bail!("lifecycle tool link path contains invalid components: {relative}");
    }
    let mut current = stage_root.to_path_buf();
    for component in relative_path.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if current == stage_root.join(relative_path) {
                    return Ok(());
                }
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    bail!(
                        "refusing lifecycle tool link through symlink or non-directory: {}",
                        current.display()
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if current == stage_root.join(relative_path) {
                    std::os::unix::fs::symlink(target, &current)?;
                    links.push(current);
                    return Ok(());
                }
                fs::create_dir(&current)
                    .with_context(|| format!("creating {}", current.display()))?;
                dirs.push(current.clone());
            }
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting {}", current.display()))
            }
        }
    }
    std::os::unix::fs::symlink(target, stage_root.join(relative_path))?;
    links.push(stage_root.join(relative_path));
    Ok(())
}

pub(super) fn command_compat_links(plan: &crate::store::plan::StorePlan) -> Vec<(String, String)> {
    let mut links = Vec::new();
    for entry in &plan.entries {
        if entry.origin != crate::store::plan::PlanEntryOrigin::Package
            || !crate::store::command_paths::is_command_entry(
                &entry.kind,
                entry.mode,
                &entry.target,
            )
        {
            continue;
        }
        let Some(host_path) = entry.host_path.as_deref() else {
            continue;
        };
        if host_path == entry.target
            || !host_path.starts_with('/')
            || !entry.target.starts_with('/')
        {
            continue;
        }
        let relative = host_path.trim_start_matches('/').to_string();
        if relative.is_empty()
            || Path::new(&relative)
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            continue;
        }
        links.push((relative, entry.target.clone()));
    }
    links
}

pub(super) fn guest_to_host(
    spec: &crate::runtime::isolation::RootfsSpec,
    guest: &str,
) -> Option<PathBuf> {
    let mut best: Option<(usize, PathBuf)> = None;
    for bind in &spec.binds {
        let target = bind.target.trim_end_matches('/');
        if target.is_empty() {
            continue;
        }
        if guest == target {
            return Some(
                bind.source
                    .join(guest.trim_start_matches(target).trim_start_matches('/')),
            );
        }
        if let Some(rest) = guest
            .strip_prefix(target)
            .and_then(|rest| rest.strip_prefix('/'))
        {
            let len = target.len();
            if best.as_ref().is_none_or(|(best_len, _)| len > *best_len) {
                best = Some((len, bind.source.join(rest)));
            }
        }
    }
    best.map(|(_, path)| path)
}

pub(super) fn host_to_guest(
    spec: &crate::runtime::isolation::RootfsSpec,
    host: &Path,
) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for bind in &spec.binds {
        let source = fs::canonicalize(&bind.source).unwrap_or_else(|_| bind.source.clone());
        if source == host {
            return Some(bind.target.clone());
        }
        if let Ok(rest) = host.strip_prefix(&source) {
            let len = source.as_os_str().len();
            if best.as_ref().is_none_or(|(best_len, _)| len > *best_len) {
                let target = format!(
                    "{}/{}",
                    bind.target.trim_end_matches('/'),
                    rest.to_string_lossy()
                );
                best = Some((len, target));
            }
        }
    }
    best.map(|(_, target)| target)
}

pub(super) fn rootfs_from_bwrap_args(
    args: &[String],
    parent: &Path,
) -> Result<crate::runtime::isolation::RootfsSpec> {
    use crate::runtime::isolation::{BindMount, RootfsSpec};
    let mut spec = RootfsSpec {
        parent: parent.to_path_buf(),
        binds: Vec::new(),
        tmpfs: Vec::new(),
        dirs: Vec::new(),
        proc: Vec::new(),
        dev: false,
        symlinks: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => break,
            "--dir" => {
                let value = args.get(i + 1).context("missing --dir value")?;
                spec.dirs.push(value.clone());
                i += 2;
            }
            "--proc" => {
                let value = args.get(i + 1).context("missing --proc value")?;
                spec.proc.push(value.clone());
                i += 2;
            }
            "--dev" => {
                let _ = args.get(i + 1).context("missing --dev value")?;
                spec.dev = true;
                i += 2;
            }
            "--tmpfs" => {
                let value = args.get(i + 1).context("missing --tmpfs value")?;
                if value != "/" && value != "/run" {
                    spec.tmpfs.push((value.clone(), "mode=1777".to_string()));
                }
                i += 2;
            }
            "--ro-bind" | "--bind" => {
                let readonly = args[i] == "--ro-bind";
                let source = args.get(i + 1).context("missing bind source")?;
                let target = args.get(i + 2).context("missing bind target")?;
                if target != "/" {
                    spec.binds.push(BindMount {
                        source: PathBuf::from(source),
                        target: target.clone(),
                        readonly,
                    });
                }
                i += 3;
            }
            "--symlink" => {
                let target = args.get(i + 1).context("missing symlink target")?;
                let destination = args.get(i + 2).context("missing symlink destination")?;
                spec.symlinks.push((destination.clone(), target.clone()));
                i += 3;
            }
            "--setenv" => i += 3,
            "--cap-drop" => i += 2,
            "--chdir" => i += 2,
            "--die-with-parent"
            | "--new-session"
            | "--clearenv"
            | "--unshare-ipc"
            | "--unshare-pid"
            | "--unshare-net"
            | "--unshare-uts"
            | "--unshare-cgroup"
            | "--unshare-cgroup-try"
            | "--unshare-all"
            | "--unshare-user" => i += 1,
            other => bail!("unsupported bwrap rootfs argument in native isolation: {other}"),
        }
    }
    Ok(spec)
}
