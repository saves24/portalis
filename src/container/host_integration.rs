//! Host entry planning, execution and ownership records.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::layout::{self, HostIntegrationEntry, Manifest};
use super::plan::PlanEntryKind;
use crate::paths::Paths;

fn logical_path(paths: &Paths, actual: &Path) -> Result<String> {
    if paths.root == Path::new("/") {
        return Ok(actual.to_string_lossy().to_string());
    }
    let relative = actual
        .strip_prefix(&paths.root)
        .with_context(|| format!("{} is outside {}", actual.display(), paths.root.display()))?;
    Ok(format!("/{}", relative.to_string_lossy()))
}

/// A host-entry action restricted to command entry directories.
#[derive(Debug, Clone)]
pub(crate) enum HostEntryAction {
    WriteFile {
        path: String,
        bytes: Vec<u8>,
        mode: u32,
    },
    Symlink {
        path: String,
        target: String,
    },
    Remove {
        path: String,
    },
}

const ENTRY_ROOTS: [&str; 6] = [
    "/usr/local/bin",
    "/usr/local/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
];

pub(crate) fn is_portalis_launcher_body(path: &Path) -> bool {
    match fs::read(path) {
        Ok(body) => body.starts_with(b"#!/bin/sh\n# moirse launcher for ")
            || body
                .split(|byte| *byte == b'\n')
                .any(|line| line.starts_with(b"# portalis-container-id=")),
        Err(_) => false,
    }
}

/// Returns whether a bare command launcher conflicts with an existing host command.
pub(crate) fn bare_launcher_conflict(
    paths: &Paths,
    command: &str,
    software: &str,
    id: &str,
    entries: &[layout::ContainerEntry],
) -> Result<bool> {
    const ROOTS: [&str; 6] = [
        "/usr/local/bin",
        "/usr/local/sbin",
        "/usr/bin",
        "/usr/sbin",
        "/bin",
        "/sbin",
    ];
    for root in ROOTS {
        let path = paths.under_path(Path::new(&format!("{root}/{command}")));
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return Ok(true);
        }
        if !is_portalis_launcher_body(&path) {
            return Ok(true);
        }
        let owner = fs::read(&path).ok().and_then(|body| launcher_owner_id(&body));
        let same_software = match owner.as_deref() {
            Some(owner) => {
                owner == id
                    || entries.iter().any(|entry| {
                        entry.id == owner
                            && entry.manifest.plan.metadata.name == software
                    })
            }
            // Accept markerless legacy launchers only for the same software.
            None => {
                path == layout::bare_launcher(paths, software)
                    || entries.iter().any(|entry| {
                        entry.manifest.plan.metadata.name == software
                            && layout::launcher_path(paths, &entry.manifest) == path
                    })
            }
        };
        if !same_software {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn launcher_owner_id(body: &[u8]) -> Option<String> {
    body.split(|byte| *byte == b'\n')
        .find_map(|line| line.strip_prefix(b"# portalis-container-id="))
        .and_then(|value| std::str::from_utf8(value).ok())
        .map(str::to_string)
}

pub(crate) fn validate_entry_path(value: &str) -> Result<String> {
    if value.is_empty()
        || value.chars().any(char::is_control)
        || value.split('/').any(|part| part == "..")
    {
        bail!("invalid host entry path: {value}");
    }
    let path = Path::new(value);
    if !path.is_absolute() {
        bail!("host entry path must be absolute: {value}");
    }
    let allowed = ENTRY_ROOTS.iter().any(|root| {
        path == Path::new(root)
            || path
                .strip_prefix(root)
                .is_ok_and(|rest| !rest.as_os_str().is_empty())
    });
    if !allowed {
        bail!("host entry path is outside the low-risk entry roots: {value}");
    }
    Ok(value.to_string())
}

fn ensure_parent_directory(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("host entry has no parent: {}", path.display()))?;
    if !parent.exists() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating host entry parent {}", parent.display()))?;
    }
    let metadata = fs::symlink_metadata(parent)
        .with_context(|| format!("reading host entry parent {}", parent.display()))?;
    if metadata.file_type().is_symlink() {
        // Allow merged-usr command directory symlinks.
        let target = fs::canonicalize(parent)
            .with_context(|| format!("resolving host entry parent {}", parent.display()))?;
        let same_name = target.file_name() == parent.file_name();
        if !target.is_dir() || !same_name {
            bail!(
                "host entry parent is an unsupported symlink: {}",
                parent.display()
            );
        }
    } else if !metadata.is_dir() {
        bail!("host entry parent is not a real directory: {}", parent.display());
    }
    if !path.starts_with(parent) {
        bail!("host entry escapes its parent: {}", path.display());
    }
    Ok(())
}

#[derive(Debug)]
enum Backup {
    Missing,
    File { bytes: Vec<u8>, mode: u32 },
    Symlink { target: std::path::PathBuf },
}

fn backup(path: &Path) -> Result<Backup> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            let target = fs::read_link(path)
                .with_context(|| format!("reading symlink {}", path.display()))?;
            Ok(Backup::Symlink { target })
        }
        Ok(metadata) if metadata.file_type().is_file() => {
            let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
            let mode = metadata.permissions().mode() & 0o7777;
            Ok(Backup::File { bytes, mode })
        }
        Ok(_) => bail!("host entry is not a regular file or symlink: {}", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Backup::Missing),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", path.display())),
    }
}

fn restore(path: &Path, previous: &Backup) -> Result<()> {
    let _ = fs::remove_file(path);
    match previous {
        Backup::Missing => {}
        Backup::File { bytes, mode } => write_file(path, bytes, *mode)?,
        Backup::Symlink { target } => {
            ensure_parent_directory(path)?;
            std::os::unix::fs::symlink(target, path)
                .with_context(|| format!("restoring symlink {}", path.display()))?;
            if let Some(parent) = path.parent() {
                let _ = crate::util::sync_dir(parent);
            }
        }
    }
    Ok(())
}

fn write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    ensure_parent_directory(path)?;
    let parent = path.parent().expect("validated parent");
    let temporary = parent.join(format!(
        ".{}.portalis-host.{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("entry"),
        std::process::id()
    ));
    let _ = fs::remove_file(&temporary);
    let mut file = crate::util::create_private(&temporary)?;
    use std::io::Write;
    file.write_all(bytes)
        .with_context(|| format!("writing {}", temporary.display()))?;
    file.sync_all()
        .with_context(|| format!("syncing {}", temporary.display()))?;
    drop(file);
    fs::set_permissions(&temporary, fs::Permissions::from_mode(mode & 0o7777))
        .with_context(|| format!("setting mode on {}", temporary.display()))?;
    fs::rename(&temporary, path)
        .with_context(|| format!("publishing {}", path.display()))?;
    let _ = crate::util::sync_dir(parent);
    Ok(())
}

/// Applies host-entry actions transactionally and records ownership in the manifest.
pub(crate) fn apply_entry_plan(
    paths: &Paths,
    id: &str,
    actions: &[HostEntryAction],
) -> Result<()> {
    let original_manifest = layout::read_manifest(paths, id)?;
    let mut manifest = original_manifest.clone();
    let mut applied: Vec<(std::path::PathBuf, Backup)> = Vec::new();
    let result = (|| -> Result<()> {
        for action in actions {
            let (logical, target) = match action {
                HostEntryAction::WriteFile { path, .. } => (path.as_str(), paths.under_path(Path::new(path))),
                HostEntryAction::Symlink { path, .. } => (path.as_str(), paths.under_path(Path::new(path))),
                HostEntryAction::Remove { path } => (path.as_str(), paths.under_path(Path::new(path))),
            };
            let logical = validate_entry_path(logical)?;
            let owned = manifest
                .host_integration
                .iter()
                .any(|entry| entry.path == logical);
            let exists = fs::symlink_metadata(&target).is_ok();
            let replaceable_launcher = exists
                && matches!(action, HostEntryAction::WriteFile { .. })
                && is_portalis_launcher_body(&target);
            if exists && !owned && !replaceable_launcher {
                bail!("refusing to overwrite unowned host entry: {logical}");
            }
            match action {
                HostEntryAction::WriteFile { bytes, mode, .. } => {
                    applied.push((target.clone(), backup(&target)?));
                    write_file(&target, bytes, *mode)?;
                    let sha256 = crate::util::sha256_bytes(bytes);
                    manifest.host_integration.retain(|entry| entry.path != logical);
                    manifest.host_integration.push(HostIntegrationEntry {
                        path: logical,
                        mode: *mode & 0o7777,
                        kind: PlanEntryKind::File { sha256 },
                    });
                }
                HostEntryAction::Symlink { target: link, .. } => {
                    applied.push((target.clone(), backup(&target)?));
                    if exists {
                        fs::remove_file(&target)
                            .with_context(|| format!("removing {logical}"))?;
                    }
                    ensure_parent_directory(&target)?;
                    std::os::unix::fs::symlink(link, &target)
                        .with_context(|| format!("creating symlink {logical}"))?;
                    if let Some(parent) = target.parent() {
                        let _ = crate::util::sync_dir(parent);
                    }
                    manifest.host_integration.retain(|entry| entry.path != logical);
                    manifest.host_integration.push(HostIntegrationEntry {
                        path: logical,
                        mode: 0o777,
                        kind: PlanEntryKind::Symlink {
                            target: link.clone(),
                        },
                    });
                }
                HostEntryAction::Remove { .. } => {
                    if exists {
                        applied.push((target.clone(), backup(&target)?));
                        fs::remove_file(&target)
                            .with_context(|| format!("removing {logical}"))?;
                        if let Some(parent) = target.parent() {
                            let _ = crate::util::sync_dir(parent);
                        }
                    }
                    manifest.host_integration.retain(|entry| entry.path != logical);
                }
            }
        }
        layout::write_manifest(paths, id, &manifest)
    })();
    if let Err(error) = result {
        // Restore host entries before restoring the old manifest.
        for (path, previous) in applied.iter().rev() {
            let _ = restore(path, previous);
        }
        let _ = layout::write_manifest(paths, id, &original_manifest);
        return Err(error);
    }
    Ok(())
}

/// Installs one launcher and records its ownership in the manifest.
pub(crate) fn write_launcher(
    paths: &Paths,
    id: &str,
    launcher: &Path,
    name: &str,
    root: &Path,
    target: &str,
    policy: &super::policy::Policy,
) -> Result<()> {
    write_launcher_pair(
        paths, id, launcher, launcher, name, root, target, policy, false,
    )
}

/// Records an existing host integration file in a manifest.
pub(crate) fn record_existing_file(
    paths: &Paths,
    manifest: &mut Manifest,
    actual: &Path,
) -> Result<()> {
    let metadata = fs::symlink_metadata(actual)
        .with_context(|| format!("reading host integration {}", actual.display()))?;
    if !metadata.file_type().is_file() {
        bail!("host integration {} is not a regular file", actual.display());
    }
    let path = logical_path(paths, actual)?;
    let mode = metadata.permissions().mode() & 0o7777;
    let sha256 = crate::util::sha256_file(actual)
        .with_context(|| format!("hashing host integration {}", actual.display()))?;
    manifest.host_integration.retain(|entry| entry.path != path);
    manifest.host_integration.push(HostIntegrationEntry {
        path,
        mode,
        kind: PlanEntryKind::File { sha256 },
    });
    Ok(())
}

pub(crate) fn is_runtime_view_body(body: &[u8]) -> bool {
    body.split(|byte| *byte == b'\n')
        .any(|line| line.starts_with(b"# portalis-runtime-view="))
}

/// Moves runtime-view ownership entries to another container manifest.
pub(crate) fn carry_runtime_views(paths: &Paths, from: &Manifest, to_id: &str) -> Result<usize> {
    let mut target = layout::read_manifest(paths, to_id)?;
    let mut carried = 0usize;
    for entry in &from.host_integration {
        let actual = paths.under_path(Path::new(&entry.path));
        let Ok(body) = fs::read(&actual) else {
            continue;
        };
        if !is_runtime_view_body(&body) {
            continue;
        }
        record_existing_file(paths, &mut target, &actual)?;
        carried += 1;
    }
    if carried > 0 {
        layout::write_manifest(paths, to_id, &target)?;
    }
    Ok(carried)
}

/// Writes one host entry file and records its ownership.
pub(crate) fn write_entry_file(
    paths: &Paths,
    id: &str,
    entry: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<()> {
    let logical = logical_path(paths, entry)?;
    validate_entry_path(&logical)?;
    apply_entry_plan(
        paths,
        id,
        &[HostEntryAction::WriteFile {
            path: logical,
            bytes: bytes.to_vec(),
            mode,
        }],
    )
}

pub(crate) struct LauncherSpec {
    pub(crate) qualified: std::path::PathBuf,
    pub(crate) bare: Option<std::path::PathBuf>,
    pub(crate) target: String,
    pub(crate) activate_bare: bool,
}

/// Removes launcher ownership records without changing launcher files.
pub(crate) fn release_launcher_ownership(
    paths: &Paths,
    id: &str,
    launchers: &[std::path::PathBuf],
) -> Result<()> {
    if launchers.is_empty() {
        return Ok(());
    }
    let mut manifest = layout::read_manifest(paths, id)?;
    let mut changed = false;
    for launcher in launchers {
        let logical = logical_path(paths, launcher)?;
        let actual = paths.under_path(Path::new(&logical));
        let canonical = fs::canonicalize(&actual).ok();
        let before = manifest.host_integration.len();
        manifest.host_integration.retain(|entry| {
            if entry.path == logical {
                return false;
            }
            let entry_actual = paths.under_path(Path::new(&entry.path));
            let same = match (&canonical, fs::canonicalize(&entry_actual).ok()) {
                (Some(left), Some(right)) => *left == right,
                _ => false,
            };
            !same
        });
        changed |= manifest.host_integration.len() != before;
    }
    if changed {
        layout::write_manifest(paths, id, &manifest)?;
    }
    Ok(())
}

/// Writes qualified and optional bare launchers and removals in one transaction.
pub(crate) fn write_launchers(
    paths: &Paths,
    id: &str,
    root: &Path,
    name: &str,
    specs: &[LauncherSpec],
    removals: &[std::path::PathBuf],
    policy: &super::policy::Policy,
) -> Result<()> {
    let manifest = layout::read_manifest_file(&root.join("manifest.json"))?;
    let mut actions = Vec::new();
    for spec in specs {
        let body = crate::container::launcher::script(&manifest.id, name, root, &spec.target, policy)?;
        let qualified_logical = logical_path(paths, &spec.qualified)?;
        validate_entry_path(&qualified_logical)?;
        actions.push(HostEntryAction::WriteFile {
            path: qualified_logical,
            bytes: body.clone().into_bytes(),
            mode: 0o755,
        });
        if spec.activate_bare {
            if let Some(bare) = &spec.bare {
                let bare_logical = logical_path(paths, bare)?;
                validate_entry_path(&bare_logical)?;
                actions.push(HostEntryAction::WriteFile {
                    path: bare_logical,
                    bytes: body.into_bytes(),
                    mode: 0o755,
                });
            }
        }
    }
    for removal in removals {
        let logical = logical_path(paths, removal)?;
        validate_entry_path(&logical)?;
        actions.push(HostEntryAction::Remove { path: logical });
    }
    if actions.is_empty() {
        return Ok(());
    }
    apply_entry_plan(paths, id, &actions)
}

/// Writes one qualified launcher and optional bare launcher transactionally.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_launcher_pair(
    paths: &Paths,
    id: &str,
    qualified: &Path,
    bare: &Path,
    name: &str,
    root: &Path,
    target: &str,
    policy: &super::policy::Policy,
    activate_bare: bool,
) -> Result<()> {
    let manifest = layout::read_manifest_file(&root.join("manifest.json"))?;
    let body = crate::container::launcher::script(&manifest.id, name, root, target, policy)?;
    let bytes = body.into_bytes();
    let mut actions = Vec::with_capacity(2);
    let qualified_logical = logical_path(paths, qualified)?;
    validate_entry_path(&qualified_logical)?;
    actions.push(HostEntryAction::WriteFile {
        path: qualified_logical,
        bytes: bytes.clone(),
        mode: 0o755,
    });
    if activate_bare {
        let bare_logical = logical_path(paths, bare)?;
        validate_entry_path(&bare_logical)?;
        actions.push(HostEntryAction::WriteFile {
            path: bare_logical,
            bytes,
            mode: 0o755,
        });
    }
    apply_entry_plan(paths, id, &actions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::layout;
    use crate::container::plan::{ContainerPlan, PackageMetadata};
    use crate::paths::Paths;
    use std::fs;

    fn fixture() -> (tempfile::TempDir, Paths, String) {
        let work = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(work.path());
        paths.ensure_layout().expect("layout");
        fs::create_dir_all(paths.under_path(Path::new("/usr/local/bin"))).expect("entries");
        let archive_sha256 = "a".repeat(64);
        let id = layout::container_id("app", "1", &archive_sha256);
        let directory = layout::directory_name("app", "1", &id);
        let root = layout::containers(&paths).join("app").join(directory);
        fs::create_dir_all(&root).expect("container root");
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: Vec::new(),
            missing: Vec::new(),
        };
        layout::write_manifest_at(
            &root.join("manifest.json"),
            &id,
            archive_sha256,
            None,
            &plan,
        )
        .expect("manifest");
        (work, paths, id)
    }

    #[test]
    fn an_entry_plan_writes_and_records_owned_host_entries() {
        let (_work, paths, id) = fixture();
        apply_entry_plan(
            &paths,
            &id,
            &[
                HostEntryAction::WriteFile {
                    path: "/usr/local/bin/app".into(),
                    bytes: b"#!/bin/sh\nexit 0\n".to_vec(),
                    mode: 0o755,
                },
                HostEntryAction::Symlink {
                    path: "/usr/local/bin/app-link".into(),
                    target: "app".into(),
                },
            ],
        )
        .expect("apply entry plan");
        let manifest = layout::read_manifest(&paths, &id).expect("manifest");
        assert_eq!(manifest.host_integration.len(), 2);
        assert_eq!(
            fs::read(paths.under_path(Path::new("/usr/local/bin/app"))).unwrap(),
            b"#!/bin/sh\nexit 0\n"
        );
        assert_eq!(
            fs::read_link(paths.under_path(Path::new("/usr/local/bin/app-link"))).unwrap(),
            Path::new("app")
        );
        apply_entry_plan(
            &paths,
            &id,
            &[HostEntryAction::Remove {
                path: "/usr/local/bin/app".into(),
            }],
        )
        .expect("remove entry");
        let manifest = layout::read_manifest(&paths, &id).expect("manifest");
        assert_eq!(manifest.host_integration.len(), 1);
        assert!(!paths.under_path(Path::new("/usr/local/bin/app")).exists());
    }

    #[test]
    fn an_entry_plan_refuses_to_overwrite_an_unowned_file() {
        let (_work, paths, id) = fixture();
        let path = paths.under_path(Path::new("/usr/local/bin/existing"));
        fs::write(&path, b"user file").expect("existing");
        let error = apply_entry_plan(
            &paths,
            &id,
            &[HostEntryAction::WriteFile {
                path: "/usr/local/bin/existing".into(),
                bytes: b"replacement".to_vec(),
                mode: 0o755,
            }],
        )
        .expect_err("unowned file must be refused");
        assert!(format!("{error:#}").contains("unowned"));
        assert_eq!(fs::read(&path).unwrap(), b"user file");
        assert!(layout::read_manifest(&paths, &id)
            .expect("manifest")
            .host_integration
            .is_empty());
    }
    #[test]
    fn bare_launcher_conflict_protects_a_host_command() {
        let (_work, paths, id) = fixture();
        let host = paths.under_path(Path::new("/usr/bin/conflict"));
        fs::create_dir_all(host.parent().unwrap()).unwrap();
        fs::write(&host, b"#!/bin/sh\n").unwrap();
        assert!(bare_launcher_conflict(&paths, "conflict", "app", &id, &[]).unwrap());
        let free = bare_launcher_conflict(&paths, "free-command", "app", &id, &[]).unwrap();
        assert!(!free);
    }

    #[test]
    fn an_unowned_legacy_launcher_is_only_replaceable_for_its_software() {
        let (_work, paths, id) = fixture();
        let legacy = layout::bare_launcher(&paths, "app");
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        fs::write(
            &legacy,
            "#!/bin/sh\n# moirse launcher for app in container app; reinstall to refresh\n",
        )
        .unwrap();
        assert!(!bare_launcher_conflict(&paths, "app", "app", &id, &[]).unwrap());
        assert!(bare_launcher_conflict(&paths, "app", "other", &id, &[]).unwrap());
    }

}
