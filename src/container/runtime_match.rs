//! Matches host ELF requirements to container runtime capabilities.

use anyhow::{Context, Result};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::layout::Manifest;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostProgramNeeds {
    pub(crate) path: PathBuf,
    pub(crate) machine: u16,
    pub(crate) bits: u8,
    pub(crate) interpreter: Option<String>,
    pub(crate) needed: Vec<String>,
    pub(crate) runpath: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuntimeViewCandidate {
    pub(crate) container_id: String,
    pub(crate) program: HostProgramNeeds,
    pub(crate) loader: Option<String>,
    pub(crate) missing_libraries: Vec<String>,
    pub(crate) compatible: bool,
}

fn validate_host_program(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        anyhow::bail!("host program path must be absolute: {}", path.display());
    }
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("reading host program {}", path.display()))?;
    if !metadata.is_file() {
        anyhow::bail!("host program is not a regular file: {}", path.display());
    }
    if metadata.permissions().mode() & 0o111 == 0 {
        anyhow::bail!("host program is not executable: {}", path.display());
    }
    Ok(())
}

/// Reads an executable host ELF.
pub(crate) fn inspect_host_program(path: &Path) -> Result<HostProgramNeeds> {
    validate_host_program(path)?;
    let resolved = std::fs::canonicalize(path)
        .with_context(|| format!("resolving host program {}", path.display()))?;
    let info = crate::elf::runnable_elf(&resolved)?
        .ok_or_else(|| anyhow::anyhow!("{} is not an ELF executable", path.display()))?;
    Ok(HostProgramNeeds {
        path: path.to_path_buf(),
        machine: info.machine,
        bits: info.bits,
        interpreter: info.interpreter,
        needed: info.needed,
        runpath: info.runpath.unwrap_or_default(),
    })
}

/// Computes a runtime view candidate for one host ELF.
pub(crate) fn candidate_for(
    manifest: &Manifest,
    path: &Path,
) -> Result<Option<RuntimeViewCandidate>> {
    let program = inspect_host_program(path)?;
    candidate_for_needs(manifest, &program)
}

/// Computes a runtime view candidate for inspected host requirements.
pub(crate) fn candidate_for_needs(
    manifest: &Manifest,
    program: &HostProgramNeeds,
) -> Result<Option<RuntimeViewCandidate>> {
    let Some(capability) = manifest.runtime_capability.as_ref() else {
        return Ok(None);
    };
    if !capability.provides_runtime {
        return Ok(None);
    }
    let loader = match program.interpreter.as_deref() {
        Some(interpreter) => {
            let wanted = Path::new(interpreter).file_name();
            capability
                .loaders
                .iter()
                .find(|loader| Path::new(loader).file_name() == wanted)
                .cloned()
        }
        None => capability.loaders.first().cloned(),
    };
    let missing_libraries: Vec<String> = program
        .needed
        .iter()
        .filter(|name| !crate::elf::is_vdso(name))
        .filter(|name| !capability.sonames.iter().any(|soname| soname == *name))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let machine_matches = capability.machine == Some(program.machine)
        && capability.bits == Some(program.bits);
    let compatible = machine_matches && loader.is_some() && missing_libraries.is_empty();
    Ok(Some(RuntimeViewCandidate {
        container_id: manifest.id.clone(),
        program: program.clone(),
        loader,
        missing_libraries,
        compatible,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::layout;
    use crate::container::plan::PackageMetadata;

    #[test]
    fn a_host_program_matches_a_container_with_its_library_sonames() {
        let work = tempfile::tempdir().expect("tempdir");
        let paths = crate::paths::Paths::at(work.path());
        paths.ensure_layout().expect("layout");
        let program = Path::new("/bin/echo");
        if !program.is_file() {
            return;
        }
        let needs = inspect_host_program(program).expect("inspect host program");
        let manifest = layout::Manifest {
            id: "runtime-1-111111111111".into(),
            archive_sha256: "0".repeat(64),
            entry: None,
            commands: Vec::new(),
            host_entry: None,
            plan: crate::container::plan::ContainerPlan {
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
            runtime_capability: Some(crate::container::detect::RuntimeCapability {
                loaders: vec!["/lib/ld-linux-aarch64.so.1".into()],
                library_dirs: vec!["/lib".into()],
                sonames: needs.needed.clone(),
                library_count: 1,
                command_count: 0,
                provides_runtime: true,
                machine: Some(needs.machine),
                bits: Some(needs.bits),
                ..Default::default()
            }),
        };
        let candidate = candidate_for(&manifest, program)
            .expect("candidate")
            .expect("runtime candidate");
        assert!(candidate.compatible, "missing: {:?}", candidate.missing_libraries);
        assert!(candidate.loader.is_some());
    }
    #[test]
    fn a_mismatched_interpreter_is_not_made_compatible_by_another_loader() {
        let manifest = layout::Manifest {
            id: "runtime-1-111111111111".into(),
            archive_sha256: "0".repeat(64),
            entry: None,
            commands: Vec::new(),
            host_entry: None,
            plan: crate::container::plan::ContainerPlan {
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
            runtime_capability: Some(crate::container::detect::RuntimeCapability {
                loaders: vec!["/lib/ld-linux-x86-64.so.2".into()],
                library_dirs: vec!["/lib".into()],
                library_count: 1,
                provides_runtime: true,
                machine: Some(62),
                bits: Some(64),
                ..Default::default()
            }),
        };
        let needs = HostProgramNeeds {
            path: PathBuf::from("/opt/example"),
            machine: 62,
            bits: 64,
            interpreter: Some("/lib/ld-musl-x86_64.so.1".into()),
            needed: Vec::new(),
            runpath: Vec::new(),
        };
        let candidate = candidate_for_needs(&manifest, &needs)
            .expect("candidate")
            .expect("runtime candidate");
        assert!(!candidate.compatible);
        assert!(candidate.loader.is_none());
    }

}
