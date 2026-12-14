//! Dependency resolution for container plans.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::cas::CasStore;
use super::depends::{applies_to, Dependency};
use super::host::{HostIndex, HostPackage};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PackageMetadata {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) depends: Vec<Dependency>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MissingDependency {
    pub(crate) required_by: String,
    pub(crate) package: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Resolution {
    pub(crate) packages: Vec<HostPackage>,
    pub(crate) missing: Vec<MissingDependency>,
}

impl Resolution {
    pub(crate) fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum PlanEntryKind {
    File { sha256: String },
    Directory,
    Symlink { target: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum PlanEntryOrigin {
    Host,
    Package,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PlanEntry {
    #[serde(skip)]
    pub(crate) source: PathBuf,
    pub(crate) target: String,
    #[serde(default)]
    pub(crate) host_path: Option<String>,
    pub(crate) mode: u32,
    pub(crate) kind: PlanEntryKind,
    pub(crate) origin: PlanEntryOrigin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ContainerPlan {
    pub(crate) metadata: PackageMetadata,
    pub(crate) packages: Vec<HostPackage>,
    pub(crate) entries: Vec<PlanEntry>,
    pub(crate) missing: Vec<MissingDependency>,
}

/// Directories whose contents are writable at runtime or are user/configuration
/// data. Extra files there are not treated as image tampering.
pub(crate) fn is_runtime_path(path: &Path) -> bool {
    matches!(
        path.components().next(),
        Some(std::path::Component::Normal(name))
            if matches!(
                name.to_str(),
                Some("tmp" | "var" | "run" | "home" | "root" | "dev" | "proc" | "sys")
            )
    )
}

fn is_command_directory(target: &str) -> bool {
    ["/usr/bin/", "/usr/local/bin/", "/usr/sbin/", "/usr/local/sbin/", "/bin/", "/sbin/"]
        .iter()
        .any(|prefix| target.starts_with(prefix))
}

fn map_link_target(original: &str, link: &str) -> Option<String> {
    let resolved = if link.starts_with('/') {
        PathBuf::from(link)
    } else {
        Path::new(original).parent()?.join(link)
    };
    let text = resolved.to_string_lossy();
    if !is_command_directory(&text) {
        return None;
    }
    let name = Path::new(&*text).file_name()?.to_str()?;
    Some(format!("/usr/bin/{name}"))
}

fn optional_targets(entries: &[String]) -> Result<BTreeSet<String>> {
    let mut targets = BTreeSet::new();
    for entry in entries {
        if entry.is_empty()
            || entry.chars().any(char::is_control)
            || entry.split('/').any(|part| part == "..")
        {
            anyhow::bail!("invalid files.optional entry: {entry:?}");
        }
        targets.insert(format!("/{}", entry.trim_start_matches('/')));
    }
    Ok(targets)
}

impl ContainerPlan {
    pub(crate) fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }

    /// Moves package-owned command files into `/usr/bin`, preserving the
    /// original host path on the entry. Dependencies keep their paths.
    pub(crate) fn unify_commands(&mut self) -> Result<Option<(String, String)>> {
        let mut primary: Option<(String, String)> = None;
        let mut commands = Vec::new();
        for entry in &mut self.entries {
            if entry.origin != PlanEntryOrigin::Package
                || entry.mode & 0o111 == 0
                || !matches!(
                    entry.kind,
                    PlanEntryKind::File { .. } | PlanEntryKind::Symlink { .. }
                )
            {
                continue;
            }
            let original = entry.target.clone();
            if !is_command_directory(&original) {
                continue;
            }
            let Some(name) = std::path::Path::new(&original)
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
            else {
                continue;
            };
            let target = format!("/usr/bin/{name}");
            entry.host_path = Some(original.clone());
            if let PlanEntryKind::Symlink { target: link } = &mut entry.kind {
                if let Some(mapped) = map_link_target(&original, link) {
                    *link = mapped;
                }
            }
            entry.target = target.clone();
            commands.push((original, target, name));
        }
        for (original, target, name) in commands {
            let existing = self.entries.iter().find(|entry| entry.target == target);
            if existing.is_some_and(|entry| entry.host_path.as_deref() != Some(original.as_str())) {
                anyhow::bail!("two command files would both become {target}");
            }
            if primary.is_none() && name == self.metadata.name {
                primary = Some((original, target));
            }
        }
        if primary.is_none() {
            primary = self
                .entries
                .iter()
                .find(|entry| entry.host_path.is_some())
                .map(|entry| (entry.host_path.clone().unwrap_or_default(), entry.target.clone()));
        }
        Ok(primary)
    }

    pub(crate) fn retain_elf_closure(
        &mut self,
        roots: &[PathBuf],
        optional: &[String],
    ) -> Result<Vec<String>> {
        let package_entries: Vec<PlanEntry> = self
            .entries
            .iter()
            .filter(|entry| entry.origin == PlanEntryOrigin::Package)
            .cloned()
            .collect();
        let host_entries: Vec<PlanEntry> = self
            .entries
            .iter()
            .filter(|entry| entry.origin == PlanEntryOrigin::Host)
            .cloned()
            .collect();
        let by_target: BTreeMap<String, PlanEntry> = package_entries
            .iter()
            .map(|entry| (entry.target.clone(), entry.clone()))
            .collect();
        let optional_targets = optional_targets(optional)?;
        if roots.is_empty() {
            if optional_targets.is_empty() {
                return Ok(Vec::new());
            }
            anyhow::bail!("files.optional names ELF files, but this package has no ELF files");
        }
        let root_targets: BTreeSet<String> = roots
            .iter()
            .map(|root| root.to_string_lossy().into_owned())
            .collect();
        for target in &optional_targets {
            if !root_targets.contains(target) {
                anyhow::bail!(
                    "files.optional names {target}, which is not an ELF file in this package"
                );
            }
        }
        let required_roots: Vec<PathBuf> = roots
            .iter()
            .filter(|root| !optional_targets.contains(&root.to_string_lossy().to_string()))
            .cloned()
            .collect();
        if required_roots.is_empty() {
            anyhow::bail!("every ELF file is optional; at least one required ELF file is needed");
        }
        let optional_roots: Vec<PathBuf> = roots
            .iter()
            .filter(|root| optional_targets.contains(&root.to_string_lossy().to_string()))
            .cloned()
            .collect();
        let mut closure_input = host_entries;
        closure_input.extend(package_entries.iter().cloned());
        let required = super::elf::close(closure_input.clone(), &required_roots)?;
        if !required.missing.is_empty() {
            return Ok(required.missing);
        }

        let mut merged: BTreeMap<String, PlanEntry> = package_entries
            .iter()
            .filter(|entry| !roots.iter().any(|root| root == Path::new(&entry.target)))
            .map(|entry| (entry.target.clone(), entry.clone()))
            .collect();
        for entry in required.entries {
            merged.insert(entry.target.clone(), entry);
        }
        let mut omitted = std::collections::BTreeSet::new();
        for root in optional_roots {
            let Some(optional) = by_target.get(&root.to_string_lossy().to_string()) else {
                continue;
            };
            if merged.contains_key(&optional.target) {
                // already pulled in by a required entry
                continue;
            }
            let mut candidate = closure_input.clone();
            candidate.push(optional.clone());
            let closure = super::elf::close(candidate, std::slice::from_ref(&root))?;
            if closure.missing.is_empty() {
                for entry in closure.entries {
                    merged.insert(entry.target.clone(), entry);
                }
            } else {
                eprintln!(
                    "optional file omitted: {} (missing {})",
                    optional.target,
                    closure.missing.join(", ")
                );
                omitted.insert(optional.target.clone());
            }
        }
        for target in omitted {
            merged.remove(&target);
        }
        self.entries = merged.into_values().collect();
        Ok(Vec::new())
    }

    pub(crate) fn insert_entry(&mut self, entry: PlanEntry) -> Result<()> {
        if let Some(existing) = self.entries.iter().find(|item| item.target == entry.target) {
            if existing == &entry {
                return Ok(());
            }
            if matches!(existing.kind, PlanEntryKind::Directory)
                && matches!(entry.kind, PlanEntryKind::Directory)
                && existing.mode == entry.mode
            {
                return Ok(());
            }
            anyhow::bail!("two sources map different content to {}", entry.target);
        }
        self.entries.push(entry);
        Ok(())
    }
}

pub(crate) fn build_plan(
    metadata: &PackageMetadata,
    host: &dyn HostIndex,
    cas: &CasStore,
) -> Result<ContainerPlan> {
    let resolution = if host.uses_packages() {
        resolve(metadata, host)?
    } else {
        Resolution::default()
    };
    if !resolution.is_complete() {
        return Ok(ContainerPlan {
            metadata: metadata.clone(),
            packages: resolution.packages,
            entries: Vec::new(),
            missing: resolution.missing,
        });
    }
    let mut by_target: BTreeMap<String, PlanEntry> = BTreeMap::new();
    for package in &resolution.packages {
        for source in &package.files {
            let Some(entry) = plan_entry(source, cas)? else {
                continue;
            };
            if let Some(existing) = by_target.get(&entry.target) {
                if existing != &entry {
                    anyhow::bail!(
                        "two host packages map different content to {}",
                        entry.target
                    );
                }
                continue;
            }
            by_target.insert(entry.target.clone(), entry);
        }
    }
    for source in host.libraries()? {
        let Some(entry) = plan_entry(&source, cas)? else {
            continue;
        };
        if let Some(existing) = by_target.get(&entry.target) {
            if existing != &entry {
                anyhow::bail!(
                    "two host libraries map different content to {}",
                    entry.target
                );
            }
            continue;
        }
        by_target.insert(entry.target.clone(), entry);
    }
    Ok(ContainerPlan {
        metadata: metadata.clone(),
        packages: resolution.packages,
        entries: by_target.into_values().collect(),
        missing: Vec::new(),
    })
}

fn plan_entry(source: &Path, cas: &CasStore) -> Result<Option<PlanEntry>> {
    let metadata = match fs::symlink_metadata(source) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::util::warn(format_args!(
                "host file {} is listed by the package database but is missing; skipping it",
                source.display()
            ));
            return Ok(None);
        }
        Err(error) => {
            return Err(anyhow::anyhow!(
                "reading {}: {error}",
                source.display()
            ))
        }
    };
    let target = source.to_string_lossy().to_string();
    let mode = metadata.permissions().mode();
    let kind = if metadata.is_dir() {
        PlanEntryKind::Directory
    } else if metadata.file_type().is_symlink() {
        let target = fs::read_link(source)
            .map_err(|error| anyhow::anyhow!("reading link {}: {error}", source.display()))?;
        PlanEntryKind::Symlink {
            target: target.to_string_lossy().to_string(),
        }
    } else if metadata.is_file() {
        PlanEntryKind::File {
            sha256: cas.add_file(source)?,
        }
    } else {
        anyhow::bail!("unsupported host file type: {}", source.display());
    };
    Ok(Some(PlanEntry {
        source: source.to_path_buf(),
        target,
        host_path: None,
        mode,
        kind,
        origin: PlanEntryOrigin::Host,
    }))
}

pub(crate) fn resolve(root: &PackageMetadata, host: &dyn HostIndex) -> Result<Resolution> {
    let mut state = State::default();
    let architecture = host.architecture()?;
    let profiles = host.build_profiles()?;
    for dependency in &root.depends {
        state.visit_group(dependency, &root.name, host, &architecture, &profiles)?;
    }
    Ok(Resolution {
        packages: state.packages.into_values().collect(),
        missing: state.missing,
    })
}

#[derive(Default)]
struct State {
    packages: BTreeMap<String, HostPackage>,
    seen: BTreeSet<String>,
    missing: Vec<MissingDependency>,
}

impl State {
    fn visit_group(
        &mut self,
        dependency: &Dependency,
        required_by: &str,
        host: &dyn HostIndex,
        architecture: &str,
        profiles: &BTreeSet<String>,
    ) -> Result<()> {
        let applicable: Vec<_> = dependency
            .alternatives
            .iter()
            .filter(|alternative| applies_to(alternative, architecture, profiles))
            .collect();
        if applicable.is_empty() {
            return Ok(());
        }
        let mut selected = None;
        for alternative in &applicable {
            if let Some(package) =
                host.package(&alternative.package, alternative.constraint.as_ref())?
            {
                selected = Some(package);
                break;
            }
        }
        let Some(package) = selected else {
            let package = dependency
                .alternatives
                .iter()
                .filter(|alternative| applies_to(alternative, architecture, profiles))
                .map(|alternative| alternative.package.as_str())
                .collect::<Vec<_>>()
                .join(" | ");
            self.missing.push(MissingDependency {
                required_by: required_by.to_string(),
                package,
            });
            return Ok(());
        };
        self.visit_package(package, host, architecture, profiles)
    }

    fn visit_package(
        &mut self,
        package: HostPackage,
        host: &dyn HostIndex,
        architecture: &str,
        profiles: &BTreeSet<String>,
    ) -> Result<()> {
        if !self.seen.insert(package.name.clone()) {
            return Ok(());
        }
        let name = package.name.clone();
        let dependencies = package.depends.clone();
        self.packages.insert(name.clone(), package);
        for dependency in dependencies {
            self.visit_group(&dependency, &name, host, architecture, profiles)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::depends::{parse_depends, VersionConstraint};
    use std::path::PathBuf;

    struct Fake {
        packages: BTreeMap<String, HostPackage>,
    }

    impl Fake {
        fn new(packages: &[(&str, &str, &str)]) -> Self {
            let mut map = BTreeMap::new();
            for (name, version, depends) in packages {
                map.insert(
                    (*name).to_string(),
                    HostPackage {
                        name: (*name).to_string(),
                        version: (*version).to_string(),
                        depends: parse_depends(depends).unwrap(),
                        files: vec![PathBuf::from(format!("/usr/lib/{name}"))],
                    },
                );
            }
            Self { packages: map }
        }
    }

    impl HostIndex for Fake {
        fn package(
            &self,
            name: &str,
            _constraint: Option<&VersionConstraint>,
        ) -> Result<Option<HostPackage>> {
            let base = name.split(':').next().unwrap_or(name);
            Ok(self.packages.get(base).cloned())
        }
    }

    fn root(depends: &str) -> PackageMetadata {
        PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: parse_depends(depends).unwrap(),
        }
    }

    #[test]
    fn resolves_a_transitive_closure() {
        let host = Fake::new(&[("libtinfo6", "6.4", ""), ("less", "590", "libtinfo6")]);
        let resolution = resolve(&root("less"), &host).unwrap();
        assert!(resolution.is_complete());
        assert_eq!(
            resolution
                .packages
                .iter()
                .map(|package| package.name.as_str())
                .collect::<Vec<_>>(),
            vec!["less", "libtinfo6"]
        );
    }

    #[test]
    fn reports_a_missing_dependency() {
        let host = Fake::new(&[]);
        let resolution = resolve(&root("less"), &host).unwrap();
        assert!(!resolution.is_complete());
        assert_eq!(resolution.missing.len(), 1);
        assert_eq!(resolution.missing[0].required_by, "app");
        assert_eq!(resolution.missing[0].package, "less");
    }

    #[test]
    fn chooses_an_installed_alternative() {
        let host = Fake::new(&[("mail-transport-agent", "1", "")]);
        let resolution = resolve(&root("default-mta | mail-transport-agent"), &host).unwrap();
        assert!(resolution.is_complete());
        assert_eq!(resolution.packages[0].name, "mail-transport-agent");
    }

    #[test]
    fn handles_a_dependency_cycle() {
        let host = Fake::new(&[("a", "1", "b"), ("b", "1", "a")]);
        let resolution = resolve(&root("a"), &host).unwrap();
        assert!(resolution.is_complete());
        assert_eq!(resolution.packages.len(), 2);
    }

    #[test]
    fn builds_entries_and_fills_the_cas() {
        use std::io::Write;
        let work = tempfile::tempdir().unwrap();
        let file = work.path().join("libfoo.so.1");
        let mut handle = fs::File::create(&file).unwrap();
        handle.write_all(b"library").unwrap();
        let mut packages = BTreeMap::new();
        packages.insert(
            "libfoo6".to_string(),
            HostPackage {
                name: "libfoo6".into(),
                version: "1".into(),
                depends: Vec::new(),
                files: vec![file.clone()],
            },
        );
        let host = Fake { packages };
        let cas = CasStore::new(work.path().join("cas"));
        let plan = build_plan(&root("libfoo6"), &host, &cas).unwrap();
        assert!(plan.is_complete());
        assert_eq!(plan.entries.len(), 1);
        let entry = &plan.entries[0];
        assert_eq!(entry.target.as_str(), file.to_string_lossy().as_ref());
        match &entry.kind {
            PlanEntryKind::File { sha256 } => {
                assert!(cas.root().join(sha256).is_file());
            }
            other => panic!("unexpected entry: {other:?}"),
        }
    }

    #[test]
    fn a_missing_dependency_keeps_the_plan_empty() {
        let work = tempfile::tempdir().unwrap();
        let host = Fake::new(&[]);
        let cas = CasStore::new(work.path().join("cas"));
        let plan = build_plan(&root("less"), &host, &cas).unwrap();
        assert!(!plan.is_complete());
        assert!(plan.entries.is_empty());
    }

    #[test]
    fn retains_only_the_elf_closure() {
        let exe = crate::elf::dynamic_elf_for_tests();
        let info = crate::elf::elf_info(&exe).unwrap();
        let mut entries = vec![PlanEntry {
            source: exe.clone(),
            target: exe.to_string_lossy().to_string(),
            host_path: None,
            mode: 0,
            kind: PlanEntryKind::File {
                sha256: "root".into(),
            },
            origin: PlanEntryOrigin::Host,
        }];
        for needed in &info.needed {
            let name = Path::new(needed).file_name().unwrap().to_string_lossy();
            entries.push(PlanEntry {
                source: PathBuf::from("/nonexistent"),
                target: format!("/usr/lib/{name}"),
                host_path: None,
                mode: 0,
                kind: PlanEntryKind::File {
                    sha256: "provider".into(),
                },
                origin: PlanEntryOrigin::Host,
            });
        }
        if let Some(interpreter) = &info.interpreter {
            let name = Path::new(interpreter)
                .file_name()
                .unwrap()
                .to_string_lossy();
            entries.push(PlanEntry {
                source: PathBuf::from("/nonexistent"),
                target: format!("/lib/{name}"),
                host_path: None,
                mode: 0,
                kind: PlanEntryKind::File {
                    sha256: "interpreter".into(),
                },
                origin: PlanEntryOrigin::Host,
            });
        }
        let mut plan = ContainerPlan {
            metadata: root(""),
            packages: Vec::new(),
            entries,
            missing: Vec::new(),
        };
        let missing = plan
            .retain_elf_closure(std::slice::from_ref(&exe), &[])
            .unwrap();
        assert!(missing.is_empty(), "{missing:?}");
        assert!(plan.entries.len() > 1);
    }

    #[test]
    fn rejects_an_optional_path_that_is_not_an_elf_root() {
        let mut plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: Vec::new(),
            missing: Vec::new(),
        };
        let error = plan
            .retain_elf_closure(&[], &["usr/lib/libmissing.so".into()])
            .unwrap_err();
        assert!(format!("{error:#}").contains("ELF file"));
    }

    #[test]
    fn rejects_a_plan_that_marks_every_elf_root_optional() {
        let exe = std::env::current_exe().unwrap();
        let mut plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: vec![PlanEntry {
                source: exe.clone(),
                target: exe.to_string_lossy().to_string(),
                host_path: None,
                mode: 0o755,
                kind: PlanEntryKind::File {
                    sha256: "root".into(),
                },
                origin: PlanEntryOrigin::Package,
            }],
            missing: Vec::new(),
        };
        let error = plan
            .retain_elf_closure(
                std::slice::from_ref(&exe),
                &[exe.to_string_lossy().trim_start_matches('/').to_string()],
            )
            .unwrap_err();
        assert!(format!("{error:#}").contains("every ELF file is optional"));
    }

    #[test]
    fn identically_moded_directories_can_merge() {
        let mut plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "app".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: Vec::new(),
            missing: Vec::new(),
        };
        let host = PlanEntry {
            source: PathBuf::from("/etc"),
            target: "/etc".into(),
            host_path: None,
            mode: 0o755,
            kind: PlanEntryKind::Directory,
            origin: PlanEntryOrigin::Host,
        };
        let payload = PlanEntry {
            source: PathBuf::from("/tmp/payload/etc"),
            target: "/etc".into(),
            host_path: None,
            mode: 0o755,
            kind: PlanEntryKind::Directory,
            origin: PlanEntryOrigin::Package,
        };
        plan.insert_entry(host).unwrap();
        plan.insert_entry(payload).unwrap();
        assert_eq!(plan.entries.len(), 1);
    }
}
