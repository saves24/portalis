//! On-disk layout for containers.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use super::permission_data::PermissionSet;
use super::plan::ContainerPlan;
use crate::paths::Paths;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Manifest {
    pub(crate) id: String,
    pub(crate) archive_sha256: String,
    pub(crate) entry: Option<String>,
    pub(crate) plan: ContainerPlan,
    #[serde(default)]
    pub(crate) permissions: PermissionSet,
}

#[derive(Debug, Clone)]
pub(crate) struct ContainerEntry {
    pub(crate) id: String,
    pub(crate) manifest: Manifest,
    pub(crate) path: PathBuf,
}

/// The user-facing selector for a container: `<name>@<short-id>`.
pub(crate) fn selector(name: &str, id: &str) -> String {
    format!("{}@{}", printable(name), short_id(id))
}

/// Strips terminal control characters from package-controlled display text.
pub(crate) fn printable(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_control() {
                '?'
            } else {
                character
            }
        })
        .collect()
}

/// The 12-character hash suffix of a container directory name.
pub(crate) fn short_id(id: &str) -> &str {
    let Some((_, tail)) = id.rsplit_once('-') else {
        return id;
    };
    if tail.len() == 12 && tail.chars().all(|character| character.is_ascii_hexdigit()) {
        tail
    } else {
        id
    }
}

/// Parses `<software>@<short-id>`.
pub(crate) fn parse_selector(value: &str) -> Result<(String, String)> {
    let Some((name, short)) = value.split_once('@') else {
        anyhow::bail!("selector must be <software>@<id>: {value}");
    };
    if name.is_empty() || short.is_empty() || short.contains('@') {
        anyhow::bail!("selector must be <software>@<id>: {value}");
    }
    if !crate::recipe::valid_package_name(name) {
        anyhow::bail!("invalid software name in selector: {name}");
    }
    if short.len() != 12 || !short.chars().all(|character| character.is_ascii_hexdigit()) {
        anyhow::bail!("container id must be 12 lowercase hexadecimal characters: {short}");
    }
    if short
        .chars()
        .any(|character| character.is_ascii_uppercase())
    {
        anyhow::bail!("container id must be lowercase: {short}");
    }
    Ok((name.to_string(), short.to_string()))
}

/// Reads every published container, ignoring staging directories without a manifest.
pub(crate) fn list_entries(paths: &Paths) -> Result<Vec<ContainerEntry>> {
    let directory = containers(paths);
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", directory.display()))
        }
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(id) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if id.starts_with('.') {
            continue;
        }
        match read_manifest(paths, id) {
            Ok(manifest) => found.push(ContainerEntry {
                id: id.to_string(),
                manifest,
                path,
            }),
            Err(error)
                if error.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
                }) =>
            {
                anyhow::bail!("container {id} has no manifest or manifest backup");
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading container {id}"));
            }
        }
    }
    found.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(found)
}

/// Reads the machine-readable active-container marker from a bare launcher.
pub(crate) fn active_id(paths: &Paths, name: &str) -> Result<Option<String>> {
    let path = bare_launcher(paths, name);
    let body = match crate::util::read_regular_nofollow(&path) {
        Ok(body) => body,
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            return Ok(None)
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    let mut ids = body
        .split(|byte| *byte == b'\n')
        .filter_map(|line| line.strip_prefix(b"# portalis-container-id="));
    let Some(id) = ids.next() else {
        return legacy_active_id(paths, name, &path, &body);
    };
    let id = std::str::from_utf8(id).context("container id marker is not UTF-8")?;
    if id.is_empty()
        || !id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
        || ids.next().is_some()
    {
        anyhow::bail!("{} has an invalid container id marker", path.display());
    }
    Ok(Some(id.to_string()))
}

fn legacy_active_id(paths: &Paths, name: &str, path: &Path, body: &[u8]) -> Result<Option<String>> {
    let entries: Vec<_> = list_entries(paths)?
        .into_iter()
        .filter(|entry| entry.manifest.plan.metadata.name == name)
        .collect();
    let mut matched = Vec::new();
    for entry in entries {
        let Some(target) = entry.manifest.entry.as_deref() else {
            continue;
        };
        let policy = entry.manifest.permissions.policy()?;
        let generated =
            super::launcher::script(&entry.id, name, &root(paths, &entry.id), target, &policy)?;
        let marker = format!("# portalis-container-id={}\n", entry.id);
        let legacy = generated.replace(&marker, "");
        if legacy.as_bytes() == body {
            matched.push(entry.id);
        }
    }
    match matched.as_slice() {
        [id] => Ok(Some(id.clone())),
        [] => anyhow::bail!(
            "{} is a legacy launcher without a valid container id marker; it does not exactly match a known launcher. Refusing to infer active state",
            path.display()
        ),
        _ => anyhow::bail!(
            "{} is a legacy launcher that matches multiple containers. Refusing to infer active state",
            path.display()
        ),
    }
}

/// Finds one container by its user-facing selector.
pub(crate) fn find_selector(paths: &Paths, value: &str) -> Result<ContainerEntry> {
    let (name, short) = parse_selector(value)?;
    let mut found: Vec<ContainerEntry> = list_entries(paths)?
        .into_iter()
        .filter(|entry| entry.manifest.plan.metadata.name == name && short_id(&entry.id) == short)
        .collect();
    match found.len() {
        0 => anyhow::bail!("no container for {value}"),
        1 => Ok(found.remove(0)),
        _ => anyhow::bail!("container selector is ambiguous: {value}"),
    }
}

pub(crate) fn bare_launcher(paths: &Paths, name: &str) -> PathBuf {
    paths.under_path(Path::new(&format!("/usr/local/bin/{name}")))
}

pub(crate) fn qualified_launcher(paths: &Paths, name: &str, short: &str) -> PathBuf {
    paths.under_path(Path::new(&format!("/usr/local/bin/{name}@{short}")))
}

pub(crate) fn container_id(name: &str, version: &str, archive_sha: &str) -> String {
    format!(
        "{}-{}-{}",
        sanitise(name, "pkg"),
        sanitise(version, "0"),
        archive_sha.get(..12).unwrap_or(archive_sha)
    )
}

fn sanitise(value: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') {
            out.push(character);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

pub(crate) fn containers(paths: &Paths) -> PathBuf {
    paths.containers_dir()
}

/// Content hashes referenced by published container manifests.
pub(crate) fn referenced_cas(paths: &Paths) -> Result<HashSet<String>> {
    let mut referenced = HashSet::new();
    for entry in list_entries(paths)? {
        for planned in &entry.manifest.plan.entries {
            if let super::plan::PlanEntryKind::File { sha256 } = &planned.kind {
                referenced.insert(sha256.clone());
            }
        }
    }
    Ok(referenced)
}

pub(crate) fn cas(paths: &Paths) -> PathBuf {
    paths.host_deps_dir()
}

pub(crate) fn directory(paths: &Paths, id: &str) -> PathBuf {
    containers(paths).join(id)
}

pub(crate) fn root(paths: &Paths, id: &str) -> PathBuf {
    directory(paths, id).join("root")
}

pub(crate) fn manifest(paths: &Paths, id: &str) -> PathBuf {
    directory(paths, id).join("manifest.json")
}

fn manifest_backup_path(path: &Path) -> PathBuf {
    path.with_extension("json.bak")
}

pub(crate) fn write_manifest(paths: &Paths, id: &str, manifest: &Manifest) -> Result<()> {
    write_manifest_file(&manifest_path(paths, id), manifest)
}

pub(crate) fn manifest_path(paths: &Paths, id: &str) -> std::path::PathBuf {
    manifest(paths, id)
}

#[cfg(test)]
pub(crate) fn write_manifest_at(
    path: &std::path::Path,
    id: &str,
    archive_sha256: String,
    entry: Option<String>,
    plan: &ContainerPlan,
) -> Result<()> {
    write_manifest_at_with_permissions(
        path,
        id,
        archive_sha256,
        entry,
        plan,
        PermissionSet::default(),
    )
}

pub(crate) fn write_manifest_at_with_permissions(
    path: &std::path::Path,
    id: &str,
    archive_sha256: String,
    entry: Option<String>,
    plan: &ContainerPlan,
    permissions: PermissionSet,
) -> Result<()> {
    write_manifest_file(
        path,
        &Manifest {
            id: id.to_string(),
            archive_sha256,
            entry,
            plan: plan.clone(),
            permissions,
        },
    )
}

fn write_manifest_file(path: &std::path::Path, manifest: &Manifest) -> Result<()> {
    let body = serde_json::to_vec_pretty(manifest).context("serializing the container manifest")?;
    write_manifest_bytes(path, &body)?;
    write_manifest_bytes(&manifest_backup_path(path), &body)
        .context("writing the container manifest backup")?;
    Ok(())
}

fn write_manifest_bytes(path: &std::path::Path, body: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let temporary = path.with_file_name(format!(
        ".{}.{}.tmp",
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "manifest".into()),
        std::process::id()
    ));
    let mut created = false;
    let result = (|| -> Result<()> {
        let mut file = crate::util::create_private(&temporary)?;
        created = true;
        file.write_all(body)
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("flushing {}", temporary.display()))?;
        fs::rename(&temporary, path).with_context(|| format!("publishing {}", path.display()))?;
        if let Some(parent) = path.parent() {
            crate::util::sync_dir(parent)
                .with_context(|| format!("syncing {}", parent.display()))?;
        }
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub(crate) fn read_manifest(paths: &Paths, id: &str) -> Result<Manifest> {
    read_manifest_at(&manifest(paths, id), id)
}

/// Reads and validates a manifest at a specific path, for callers that must
/// check an older layout before moving it.
pub(crate) fn read_manifest_at(path: &Path, id: &str) -> Result<Manifest> {
    if id.is_empty()
        || id == "."
        || id == ".."
        || !id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
    {
        anyhow::bail!("invalid container id: {id:?}");
    }
    let body = match crate::util::read_regular_nofollow(path) {
        Ok(body) => body,
        Err(error)
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            let backup = manifest_backup_path(path);
            crate::util::warn(format_args!(
                "container manifest {} is missing; using backup {}",
                path.display(),
                backup.display()
            ));
            crate::util::read_regular_nofollow(&backup).with_context(|| {
                format!("reading container manifest backup {}", backup.display())
            })?
        }
        Err(error) => return Err(error),
    };
    let manifest: Manifest =
        serde_json::from_slice(&body).context("parsing the container manifest")?;
    if manifest.id != id {
        anyhow::bail!(
            "container manifest id does not match its directory: {} != {id}",
            manifest.id
        );
    }
    if !crate::recipe::valid_package_name(&manifest.plan.metadata.name) {
        anyhow::bail!(
            "invalid package name in container manifest: {:?}",
            manifest.plan.metadata.name
        );
    }
    if manifest.archive_sha256.len() != 64
        || !manifest
            .archive_sha256
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
    {
        anyhow::bail!("invalid archive SHA-256 in container manifest: {id}");
    }
    if container_id(
        &manifest.plan.metadata.name,
        &manifest.plan.metadata.version,
        &manifest.archive_sha256,
    ) != id
    {
        anyhow::bail!("container id does not match its manifest metadata: {id}");
    }
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn makes_a_stable_id() {
        assert_eq!(
            container_id("less", "590:2", "0123456789abcdef"),
            "less-590_2-0123456789ab"
        );
        assert_eq!(
            container_id("bad name", "1", "0123456789abcdef"),
            "bad_name-1-0123456789ab"
        );
    }

    #[test]
    fn builds_and_parses_user_selectors() {
        let id = "app-1-0123456789ab";
        assert_eq!(short_id(id), "0123456789ab");
        assert_eq!(selector("app", id), "app@0123456789ab");
        assert_eq!(
            parse_selector("app@0123456789ab").unwrap(),
            ("app".to_string(), "0123456789ab".to_string())
        );
        assert!(parse_selector("app").is_err());
        assert!(parse_selector("app@0123456789AB").is_err());
        assert!(parse_selector("app@short").is_err());
        assert!(parse_selector("bad name@0123456789ab").is_err());
    }

    #[test]
    fn places_state_below_the_root() {
        let paths = Paths::at("/tmp/portalis-layout-test");
        assert_eq!(
            containers(&paths),
            PathBuf::from("/tmp/portalis-layout-test/var/portalis/containers")
        );
        assert_eq!(
            root(&paths, "app-1-abcdef"),
            PathBuf::from("/tmp/portalis-layout-test/var/portalis/containers/app-1-abcdef/root")
        );
    }

    #[test]
    fn a_manifest_does_not_persist_host_source_paths() {
        use crate::container::plan::{PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin};
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let id = container_id("app", "1", archive_sha256);
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![PlanEntry {
                source: std::path::PathBuf::from("/host/store/usr/bin/app"),
                target: "/usr/bin/app".into(),
                mode: 0o755,
                kind: PlanEntryKind::Directory,
                origin: PlanEntryOrigin::Package,
            }],
            missing: Vec::new(),
        };
        let path = manifest(&paths, &id);
        write_manifest_at(&path, &id, archive_sha256.into(), None, &plan).unwrap();
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(
            !body.contains("/host/store"),
            "a host source path was persisted:\n{body}"
        );
        assert!(body.contains("\"/usr/bin/app\""));
    }

    #[test]
    fn writes_and_reads_a_manifest() {
        use crate::container::plan::PackageMetadata;
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let id = container_id("app", "1", archive_sha256);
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
        write_manifest_at(
            &manifest(&paths, &id),
            &id,
            archive_sha256.into(),
            Some("/usr/bin/app".into()),
            &plan,
        )
        .unwrap();
        let manifest = read_manifest(&paths, &id).unwrap();
        assert_eq!(manifest.id, id);
        assert_eq!(manifest.archive_sha256, archive_sha256);
        assert_eq!(manifest.entry, Some("/usr/bin/app".into()));
        assert_eq!(manifest.plan.metadata.name, "app");

        let path = super::manifest(&paths, &id);
        let mut damaged = read_manifest(&paths, &id).unwrap();
        damaged.id = "different-id".into();
        std::fs::write(&path, serde_json::to_vec(&damaged).unwrap()).unwrap();
        assert!(read_manifest(&paths, &id).is_err());
        damaged.id = id.clone();
        damaged.plan.metadata.name = "../escape".into();
        std::fs::write(&path, serde_json::to_vec(&damaged).unwrap()).unwrap();
        assert!(read_manifest(&paths, &id).is_err());
    }

    #[test]
    fn a_missing_manifest_uses_its_backup() {
        use crate::container::plan::PackageMetadata;

        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let id = container_id("app", "1", archive_sha256);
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
        let path = manifest(&paths, &id);
        write_manifest_at(&path, &id, archive_sha256.into(), None, &plan).unwrap();
        let backup = manifest_backup_path(&path);
        assert!(backup.is_file(), "the manifest backup was not written");
        std::fs::remove_file(&path).unwrap();

        let recovered = read_manifest(&paths, &id).unwrap();
        assert_eq!(recovered.archive_sha256, archive_sha256);
        assert_eq!(recovered.plan.metadata.name, "app");

        std::fs::remove_file(&backup).unwrap();
        assert!(
            list_entries(&paths).is_err(),
            "a container with neither manifest nor backup was silently hidden"
        );
    }

    #[test]
    fn version_rollback_switches_a_unique_container() {
        use crate::container::plan::PackageMetadata;

        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let id = container_id("app", "1.0", archive_sha256);
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1.0".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: Vec::new(),
            missing: Vec::new(),
        };
        write_manifest_at(
            &manifest(&paths, &id),
            &id,
            archive_sha256.into(),
            Some("/usr/bin/app".into()),
            &plan,
        )
        .unwrap();

        let selected = super::super::switch::rollback_version(&paths, "app", "1.0").unwrap();
        assert_eq!(selected, selector("app", &id));
        let launcher = bare_launcher(&paths, "app");
        let body = std::fs::read_to_string(&launcher).unwrap();
        assert!(body.contains(&format!("# portalis-container-id={id}")));
    }

    #[test]
    fn active_id_comes_from_a_machine_readable_marker() {
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let launcher = bare_launcher(&paths, "app");
        std::fs::create_dir_all(launcher.parent().unwrap()).unwrap();
        std::fs::write(
            &launcher,
            "#!/bin/sh\n# portalis-container-id=app-1-abcdef123456\n",
        )
        .unwrap();
        assert_eq!(
            active_id(&paths, "app").unwrap().as_deref(),
            Some("app-1-abcdef123456")
        );
        std::fs::write(&launcher, "#!/bin/sh\n").unwrap();
        assert!(active_id(&paths, "app").is_err());
        std::fs::remove_file(&launcher).unwrap();
        let external = work.path().join("external-launcher");
        std::fs::write(
            &external,
            "#!/bin/sh\n# portalis-container-id=app-1-abcdef123456\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&external, &launcher).unwrap();
        assert!(active_id(&paths, "app").is_err());
    }

    #[test]
    fn identifies_an_exact_legacy_launcher_for_existing_containers() {
        use crate::container::plan::{ContainerPlan, PackageMetadata};

        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let archive_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let id = container_id("app", "1", archive_sha256);
        let directory = directory(&paths, &id);
        std::fs::create_dir_all(&directory).unwrap();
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
        write_manifest_at(
            &manifest(&paths, &id),
            &id,
            archive_sha256.into(),
            Some("/usr/bin/app".into()),
            &plan,
        )
        .unwrap();
        let generated = super::super::launcher::script(
            &id,
            "app",
            &root(&paths, &id),
            "/usr/bin/app",
            &super::super::permission_data::PermissionSet::default()
                .policy()
                .unwrap(),
        )
        .unwrap();
        let legacy = generated.replace(&format!("# portalis-container-id={id}\n"), "");
        let launcher = bare_launcher(&paths, "app");
        std::fs::create_dir_all(launcher.parent().unwrap()).unwrap();
        std::fs::write(&launcher, legacy).unwrap();

        assert_eq!(
            active_id(&paths, "app").unwrap().as_deref(),
            Some(id.as_str())
        );
        let selector = selector("app", &id);
        assert!(
            super::super::switch::which(&paths, "app")
                .unwrap()
                .iter()
                .any(|line| line.starts_with("* ")),
            "which did not recognize the legacy launcher as active"
        );
        super::super::switch::switch(&paths, &selector).unwrap();
        let migrated = std::fs::read_to_string(&launcher).unwrap();
        assert!(migrated.contains(&format!("# portalis-container-id={id}")));
        crate::container::remove::remove(&paths, &selector).unwrap();
        assert!(!launcher.exists());
        assert!(!directory.exists());
    }

    #[test]
    fn damaged_manifests_are_reported_instead_of_hidden() {
        let work = tempfile::tempdir().unwrap();
        let paths = Paths::at(work.path());
        let broken = directory(&paths, "broken");
        std::fs::create_dir_all(&broken).unwrap();
        std::fs::write(manifest(&paths, "broken"), b"{").unwrap();
        assert!(list_entries(&paths).is_err());
    }
}
