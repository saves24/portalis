//! Plans per-program runtime views for managed host programs.

use anyhow::Result;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::layout::Manifest;
use super::runtime_match::{self, HostProgramNeeds};
use crate::paths::Paths;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuntimePolicyCandidate {
    pub(crate) container_id: String,
    pub(crate) program: HostProgramNeeds,
    pub(crate) loader: String,
    pub(crate) missing_libraries: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RuntimePolicyPlan {
    pub(crate) container_id: String,
    pub(crate) candidates: Vec<RuntimePolicyCandidate>,
}

fn host_satisfies_needed(needs: &HostProgramNeeds, name: &str) -> bool {
    if crate::elf::is_vdso(name) {
        return true;
    }
    let available = crate::elf::ldconfig_libraries();
    if available.contains_key(name) {
        return true;
    }
    needs.runpath.iter().any(|directory| {
        let directory = Path::new(directory);
        directory.is_absolute() && directory.join(name).is_file()
    })
}

/// Returns libraries required by a program that are missing on the host.
pub(crate) fn missing_on_host(needs: &HostProgramNeeds) -> Vec<String> {
    needs
        .needed
        .iter()
        .filter(|name| !host_satisfies_needed(needs, name))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Plans a runtime view candidate for a host program.
pub(crate) fn plan_program(
    manifest: &Manifest,
    program: &HostProgramNeeds,
) -> Result<Option<RuntimePolicyCandidate>> {
    let Some(matched) = runtime_match::candidate_for_needs(manifest, program)? else {
        return Ok(None);
    };
    if !matched.compatible {
        return Ok(None);
    }
    if missing_on_host(program).is_empty() {
        return Ok(None);
    }
    let Some(loader) = matched.loader else {
        return Ok(None);
    };
    Ok(Some(RuntimePolicyCandidate {
        container_id: manifest.id.clone(),
        program: program.clone(),
        loader,
        missing_libraries: matched.missing_libraries,
    }))
}

/// Lists executable ELF programs in the Portalis host store.
pub(crate) fn managed_host_programs(paths: &Paths) -> Vec<PathBuf> {
    fn walk(root: &Path, relative: &Path, out: &mut BTreeSet<PathBuf>) {
        let directory = root.join(relative);
        let Ok(entries) = fs::read_dir(&directory) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                let depth = relative.components().count();
                if depth < 8 {
                    walk(root, &relative.join(entry.file_name()), out);
                }
                continue;
            }
            if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
                continue;
            }
            if crate::elf::is_elf(&path) {
                out.insert(path);
            }
        }
    }
    let mut programs = BTreeSet::new();
    let store = paths.store();
    let Ok(packages) = fs::read_dir(&store) else {
        return Vec::new();
    };
    for package in packages.flatten() {
        let root = package.path();
        if !root.is_dir() {
            continue;
        }
        for prefix in ["usr/bin", "usr/sbin", "bin", "sbin"] {
            walk(&root, Path::new(prefix), &mut programs);
        }
    }
    programs.into_iter().collect()
}

/// Builds a read-only plan for all managed host programs.
pub(crate) fn plan(paths: &Paths, manifest: &Manifest) -> Result<RuntimePolicyPlan> {
    let mut plan = RuntimePolicyPlan {
        container_id: manifest.id.clone(),
        candidates: Vec::new(),
    };
    for path in managed_host_programs(paths) {
        let needs = runtime_match::inspect_host_program(&path)?;
        if let Some(candidate) = plan_program(manifest, &needs)? {
            plan.candidates.push(candidate);
        }
    }
    Ok(plan)
}

/// Runs best-effort runtime view reconciliation and returns warnings.
pub(crate) fn reconcile(paths: &Paths) -> Vec<String> {
    let mut warnings = Vec::new();
    let entries = match super::layout::list_entries(paths) {
        Ok(entries) => entries,
        Err(error) => {
            warnings.push(format!("runtime policy could not list containers: {error:#}"));
            return warnings;
        }
    };
    let providers: Vec<_> = entries
        .iter()
        .filter(|entry| !entry.archived)
        .filter(|entry| {
            entry
                .manifest
                .runtime_capability
                .as_ref()
                .is_some_and(|capability| capability.provides_runtime)
        })
        .collect();
    if providers.is_empty() {
        return warnings;
    }
    for program_path in managed_host_programs(paths) {
        let needs = match runtime_match::inspect_host_program(&program_path) {
            Ok(needs) => needs,
            Err(error) => {
                warnings.push(format!(
                    "runtime policy skipped {}: {error:#}",
                    program_path.display()
                ));
                continue;
            }
        };
        let mut matches = Vec::new();
        for provider in &providers {
            match plan_program(&provider.manifest, &needs) {
                Ok(Some(candidate)) => matches.push(candidate),
                Ok(None) => {}
                Err(error) => warnings.push(format!(
                    "runtime policy could not inspect {}: {error:#}",
                    provider.id
                )),
            }
        }
        if matches.len() > 1 {
            warnings.push(format!(
                "runtime policy skipped {}: several active runtime providers match",
                program_path.display()
            ));
            continue;
        }
        let Some(candidate) = matches.into_iter().next() else {
            continue;
        };
        let Some(name) = program_path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let entry = paths.under_path(Path::new(&format!("/usr/local/bin/{name}-runtime")));
        if let Err(error) = super::runtime_view::install_view(
            paths,
            &candidate.container_id,
            &entry,
            &candidate.program.path,
            Some(&candidate.loader),
        ) {
            warnings.push(format!(
                "runtime policy did not create {} for {}: {error:#}",
                entry.display(),
                program_path.display()
            ));
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::detect::RuntimeCapability;
    use crate::container::layout;
    use crate::container::plan::{ContainerPlan, PackageMetadata};

    fn manifest(capability: RuntimeCapability) -> Manifest {
        layout::Manifest {
            id: "runtime-1-111111111111".into(),
            archive_sha256: "0".repeat(64),
            entry: None,
            commands: Vec::new(),
            host_entry: None,
            plan: ContainerPlan {
                metadata: PackageMetadata {
                    name: "runtime".into(),
                    version: "1".into(),
                    depends: Vec::new(),
                },
                packages: Vec::new(),
                entries: Vec::new(),
                missing: Vec::new(),
            },
            permissions: Default::default(),
            active: false,
            host_integration: Vec::new(),
            runtime_capability: Some(capability),
        }
    }

    #[test]
    fn plan_skips_a_program_whose_libraries_already_exist_on_the_host() {
        let Some(program) = ["/bin/echo", "/usr/bin/env"]
            .into_iter()
            .map(PathBuf::from)
            .find(|path| path.is_file())
        else {
            return;
        };
        let needs = runtime_match::inspect_host_program(&program).expect("inspect");
        let manifest = manifest(RuntimeCapability {
            loaders: vec!["/lib/ld-linux-aarch64.so.1".into()],
            library_dirs: vec!["/lib".into()],
            sonames: needs.needed.clone(),
            library_count: 1,
            command_count: 0,
            provides_runtime: true,
            machine: Some(needs.machine),
            bits: Some(needs.bits),
            ..Default::default()
        });
        assert!(plan_program(&manifest, &needs).expect("plan").is_none());
    }

    #[test]
    fn plan_requires_a_missing_host_library() {
        let needs = HostProgramNeeds {
            path: PathBuf::from("/nonexistent/program"),
            machine: 183,
            bits: 64,
            interpreter: Some("/lib/ld-linux-aarch64.so.1".into()),
            needed: vec!["libmissing-portalis-test.so.1".into()],
            runpath: Vec::new(),
        };
        let manifest = manifest(RuntimeCapability {
            loaders: vec!["/lib/ld-linux-aarch64.so.1".into()],
            library_dirs: vec!["/lib".into()],
            sonames: vec!["libmissing-portalis-test.so.1".into()],
            library_count: 1,
            command_count: 0,
            provides_runtime: true,
            machine: Some(needs.machine),
            bits: Some(needs.bits),
            ..Default::default()
        });
        let candidate = plan_program(&manifest, &needs).expect("plan").expect("candidate");
        assert_eq!(candidate.loader, "/lib/ld-linux-aarch64.so.1");
        assert!(candidate.missing_libraries.is_empty());
    }
}
