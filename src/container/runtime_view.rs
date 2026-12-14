//! Generates host entry scripts for container-backed runtime views.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::host_integration;
use super::layout;
use crate::paths::Paths;

const LIBRARY_DIRS: [&str; 5] = [
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/usr/local/lib",
];

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn validate_absolute(value: &str, what: &str) -> Result<()> {
    if value.is_empty()
        || value.chars().any(char::is_control)
        || value.split('/').any(|part| part == "..")
        || !value.starts_with('/')
    {
        bail!("invalid {what}: {value}");
    }
    Ok(())
}

fn validate_host_program(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        bail!("runtime-view host program must be absolute: {}", path.display());
    }
    let metadata = fs::metadata(path)
        .with_context(|| format!("reading host program {}", path.display()))?;
    if !metadata.is_file() {
        bail!("runtime-view host program is not a regular file: {}", path.display());
    }
    if metadata.permissions().mode() & 0o111 == 0 {
        bail!("runtime-view host program is not executable: {}", path.display());
    }
    let resolved = fs::canonicalize(path)
        .with_context(|| format!("resolving host program {}", path.display()))?;
    if !crate::elf::is_elf(&resolved) {
        bail!("runtime-view host program is not an ELF executable: {}", path.display());
    }
    Ok(())
}

fn validate_loader(root: &Path, loader: &str) -> Result<()> {
    validate_absolute(loader, "runtime-view loader")?;
    let root_canonical = fs::canonicalize(root)
        .with_context(|| format!("resolving container root {}", root.display()))?;
    let candidate = root.join(loader.trim_start_matches('/'));
    let canonical = fs::canonicalize(&candidate)
        .with_context(|| format!("resolving container loader {}", candidate.display()))?;
    if !canonical.starts_with(&root_canonical) {
        bail!(
            "runtime-view loader {} escapes container root {}",
            candidate.display(),
            root.display()
        );
    }
    let metadata = fs::metadata(&canonical)
        .with_context(|| format!("reading container loader {}", canonical.display()))?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
        bail!("runtime-view container loader is not executable: {}", canonical.display());
    }
    Ok(())
}

fn find_loader(root: &Path) -> Result<String> {
    for candidate in [
        "/lib/ld-linux-aarch64.so.1",
        "/lib64/ld-linux-x86-64.so.2",
        "/lib/ld-linux-x86-64.so.2",
        "/lib64/ld-linux-aarch64.so.1",
        "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
        "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    ] {
        if validate_loader(root, candidate).is_ok() {
            return Ok(candidate.to_string());
        }
    }
    bail!("no glibc dynamic loader was found in the container")
}

/// Installs a runtime-view entry for one host program.
pub(crate) fn install_view(
    paths: &Paths,
    id: &str,
    entry: &Path,
    host_program: &Path,
    loader: Option<&str>,
) -> Result<()> {
    let manifest = layout::read_manifest(paths, id)?;
    let root = layout::root(paths, id);
    validate_host_program(host_program)?;
    let loader = match loader {
        Some(loader) => loader.to_string(),
        None => find_loader(&root)?,
    };
    validate_loader(&root, &loader)?;
    let name = &manifest.plan.metadata.name;
    let active_base = layout::containers(paths).join(name);
    let loader = quote(&loader);
    let host_program = quote(&host_program.to_string_lossy());
    let library_dirs = LIBRARY_DIRS.join(" ");
    let base = quote(&active_base.to_string_lossy());
    let script = format!(
        "#!/bin/sh\n# moirse runtime view for software {name}\n# portalis-runtime-view={name}\nset -eu\nactive_base={base}\nroot=''\nfor candidate in \"$active_base\"/*; do\n  if [ -d \"$candidate\" ]; then\n    if [ -n \"$root\" ]; then echo \"moirse: several active containers for {name}\" >&2; exit 126; fi\n    root=\"$candidate\"\n  fi\ndone\nif [ -z \"$root\" ]; then echo \"moirse: no active container for {name}\" >&2; exit 127; fi\nloader={loader}\nif [ ! -x \"$root$loader\" ]; then echo \"moirse: runtime-view loader not found: $root$loader\" >&2; exit 127; fi\nlibs=''\nfor dir in {library_dirs}; do\n  if [ -d \"$root$dir\" ]; then\n    if [ -n \"$libs\" ]; then libs=\"$libs:$root$dir\"; else libs=\"$root$dir\"; fi\n  fi\ndone\nexec \"$root$loader\" --inhibit-cache --library-path \"$libs\" {host_program} \"$@\"\n",
        name = name,
        base = base,
        loader = loader,
        library_dirs = library_dirs,
        host_program = host_program,
    );
    host_integration::write_entry_file(paths, id, entry, script.as_bytes(), 0o755)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use crate::container::layout::{self, Manifest};
    use crate::container::permission_data::PermissionSet;
    use crate::container::plan::{ContainerPlan, PackageMetadata};
    use std::process::Command;

    fn host_loader_and_libc() -> Option<(PathBuf, PathBuf)> {
        let (loader, libc) = if cfg!(target_arch = "aarch64") {
            (
                PathBuf::from("/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"),
                PathBuf::from("/lib/aarch64-linux-gnu/libc.so.6"),
            )
        } else if cfg!(target_arch = "x86_64") {
            (
                PathBuf::from("/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"),
                PathBuf::from("/lib/x86_64-linux-gnu/libc.so.6"),
            )
        } else {
            return None;
        };
        (loader.is_file() && libc.is_file()).then_some((loader, libc))
    }

    #[test]
    fn runtime_view_runs_a_host_program_with_container_loader() {
        let Some((loader_source, libc_source)) = host_loader_and_libc() else {
            return;
        };
        let host_program = ["/usr/bin/bash", "/bin/bash", "/bin/sh"]
            .into_iter()
            .map(PathBuf::from)
            .find(|path| path.is_file());
        let Some(host_program) = host_program else {
            return;
        };
        let work = tempfile::tempdir().expect("tempdir");
        let paths = Paths::at(work.path());
        paths.ensure_layout().expect("layout");
        let archive_sha256 = "a".repeat(64);
        let id = layout::container_id("runtime", "1", &archive_sha256);
        let directory = layout::directory_name("runtime", "1", &id);
        let root = layout::active_container_path(&paths, "runtime", &directory);
        fs::create_dir_all(root.join("lib")).expect("container lib");
        let loader_name = if cfg!(target_arch = "aarch64") {
            "ld-linux-aarch64.so.1"
        } else {
            "ld-linux-x86-64.so.2"
        };
        fs::copy(&loader_source, root.join("lib").join(loader_name)).expect("copy loader");
        fs::copy(&libc_source, root.join("lib/libc.so.6")).expect("copy libc");
        let plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "runtime".into(),
                version: "1".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: Vec::new(),
            missing: Vec::new(),
        };
        layout::write_manifest_at_with_host(
            &root.join("manifest.json"),
            &id,
            archive_sha256,
            None,
            None,
            &plan,
            PermissionSet::default(),
        )
        .expect("manifest");
        let entry = paths.under_path(Path::new("/usr/local/bin/echo-runtime"));
        install_view(
            &paths,
            &id,
            &entry,
            &host_program,
            None,
        )
        .expect("install runtime view");
        let output = Command::new(&entry)
            .args(["-c", "printf runtime-view-ok"])
            .output()
            .expect("execute runtime view");
        assert!(output.status.success(), "status: {:?}, stderr: {}", output.status, String::from_utf8_lossy(&output.stderr));
        assert_eq!(String::from_utf8_lossy(&output.stdout), "runtime-view-ok");
        let manifest: Manifest = layout::read_manifest(&paths, &id).expect("manifest");
        assert!(manifest.host_integration.iter().any(|item| item.path == "/usr/local/bin/echo-runtime"));
        let archived_root = layout::archive_container_path(&paths, "runtime", &directory);
        if let Some(parent) = archived_root.parent() {
            fs::create_dir_all(parent).expect("archive parent");
        }
        fs::rename(&root, &archived_root).expect("archive old container");
        let next_archive_sha = "b".repeat(64);
        let next_id = layout::container_id("runtime", "2", &next_archive_sha);
        let next_directory = layout::directory_name("runtime", "2", &next_id);
        let next_root = layout::active_container_path(&paths, "runtime", &next_directory);
        fs::create_dir_all(next_root.join("lib")).expect("next container lib");
        fs::copy(&loader_source, next_root.join("lib").join(loader_name)).expect("copy next loader");
        fs::copy(&libc_source, next_root.join("lib/libc.so.6")).expect("copy next libc");
        let next_plan = ContainerPlan {
            metadata: PackageMetadata {
                name: "runtime".into(),
                version: "2".into(),
                depends: Vec::new(),
            },
            packages: Vec::new(),
            entries: Vec::new(),
            missing: Vec::new(),
        };
        layout::write_manifest_at_with_host(
            &next_root.join("manifest.json"),
            &next_id,
            next_archive_sha,
            None,
            None,
            &next_plan,
            PermissionSet::default(),
        )
        .expect("next manifest");
        let carried = host_integration::carry_runtime_views(&paths, &manifest, &next_id)
            .expect("carry runtime view ownership");
        assert_eq!(carried, 1);
        let next_manifest = layout::read_manifest(&paths, &next_id).expect("next manifest");
        assert!(next_manifest
            .host_integration
            .iter()
            .any(|item| item.path == "/usr/local/bin/echo-runtime"));
        let active = Command::new(&entry)
            .args(["-c", "printf runtime-view-active-next"])
            .output()
            .expect("execute runtime view after version switch");
        assert!(active.status.success(), "stderr: {}", String::from_utf8_lossy(&active.stderr));
        assert_eq!(String::from_utf8_lossy(&active.stdout), "runtime-view-active-next");
    }
}
