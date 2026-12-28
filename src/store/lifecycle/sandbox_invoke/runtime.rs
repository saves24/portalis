//! CAS runtime materialization and native isolation script execution.

use anyhow::Result;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use super::super::ownership::{relax_stage_ownership, restore_stage_ownership};
use super::super::reconcile::{guest_to_host, host_to_guest, rootfs_from_bwrap_args};
use super::super::sandbox::Sandbox;

impl Sandbox {
    pub(crate) fn materialize_cas_runtime(
        &self,
        spec: &mut crate::runtime::isolation::RootfsSpec,
        shell: &str,
    ) -> Result<()> {
        use crate::runtime::isolation::BindMount;
        use std::collections::HashSet;
        let cas = crate::store::cas::CasStore::new(self.cas_root.clone());
        cas.ensure_private_storage()?;
        let view = self
            ._work
            .path()
            .join(format!("cas-runtime-{}", self.script_counter));
        fs::create_dir_all(&view)?;
        let mut queue: Vec<PathBuf> = Vec::new();
        if let Some(host) = guest_to_host(spec, shell) {
            queue.push(host);
        }
        let mut seen = HashSet::new();
        let mut overrides = Vec::new();
        let mut counter = 0usize;
        while let Some(candidate) = queue.pop() {
            let host = match fs::canonicalize(&candidate) {
                Ok(path) => path,
                Err(_) => continue,
            };
            if !host.is_file() || !seen.insert(host.clone()) {
                continue;
            }
            let Some(guest) = host_to_guest(spec, &host) else {
                continue;
            };
            let metadata = fs::metadata(&host)?;
            if metadata.file_type().is_file() {
                let digest = cas.add_file(&host)?;
                counter += 1;
                let destination = view.join(format!("{counter}"));
                let mode = metadata.mode() & 0o7777;
                cas.copy_verified_to(&digest, &destination, mode)?;
                overrides.push(BindMount {
                    source: destination,
                    target: guest,
                    readonly: true,
                });
            }
            if let Some(info) = crate::elf::elf_info(&host) {
                if let Some(interpreter) = info.interpreter {
                    queue.push(PathBuf::from(interpreter));
                }
                let candidates = crate::elf::ldconfig_library_candidates();
                for needed in info.needed {
                    let base = Path::new(&needed)
                        .file_name()
                        .and_then(|part| part.to_str())
                        .unwrap_or(&needed);
                    if let Some(path) = crate::elf::find_ldconfig_library(
                        &candidates,
                        &needed,
                        base,
                        info.bits,
                        info.machine,
                    ) {
                        queue.push(path);
                    }
                }
            }
        }
        spec.binds.extend(overrides);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_native_script(
        &self,
        args_cmd: &[String],
        shell: &str,
        main_name: &str,
        script_args: &[String],
        environment: &[(&str, String)],
        log_file: &Path,
        label: &str,
    ) -> Result<Option<std::process::ExitStatus>> {
        let parent = self._work.path().join("native-rootfs");
        fs::create_dir_all(&parent)?;
        let mut spec = match rootfs_from_bwrap_args(args_cmd, &parent) {
            Ok(spec) => spec,
            Err(error) => {
                crate::say!(
                    "lifecycle  fallback bubblewrap: cannot describe native rootfs for package {}, script {label}: {error:#}",
                    self.package_name
                );
                return Ok(None);
            }
        };
        if let Err(error) = self.materialize_cas_runtime(&mut spec, shell) {
            crate::say!(
                "lifecycle  fallback bubblewrap: CAS host runtime materialization failed for package {}, script {label}: {error:#}",
                self.package_name
            );
            return Ok(None);
        }
        let config = crate::runtime::isolation::IsolationConfig::rootfs(spec, true, false);
        let isolation = match crate::runtime::isolation::Isolation::create(config) {
            Ok(isolation) => isolation,
            Err(error) => {
                crate::say!(
                    "lifecycle  fallback bubblewrap: cannot create pstratum isolation for package {}, script {label}: {error:#}",
                    self.package_name
                );
                return Ok(None);
            }
        };
        let mut command_args = vec![format!("/scripts/{main_name}")];
        command_args.extend(script_args.iter().cloned());
        let os_args: Vec<std::ffi::OsString> = command_args.into_iter().map(Into::into).collect();
        let mut command = match isolation.command(Path::new(shell), &os_args) {
            Ok(command) => command,
            Err(error) => {
                crate::say!(
                    "lifecycle  fallback bubblewrap: cannot prepare pstratum isolation command for package {}, script {label}: {error:#}",
                    self.package_name
                );
                return Ok(None);
            }
        };
        command.env_clear();
        for (key, value) in environment {
            command.env(key, value);
        }
        let log = fs::OpenOptions::new().append(true).open(log_file)?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log));
        let ownership = relax_stage_ownership(&self.stage_root)?;
        let result = match command.spawn() {
            Ok(mut child) => isolation.wait(&mut child),
            Err(error) => Err(error.into()),
        };
        restore_stage_ownership(&self.stage_root, &ownership)?;
        isolation.destroy()?;
        match result {
            Ok(status) => Ok(Some(status)),
            Err(error) => {
                crate::say!(
                    "lifecycle  fallback bubblewrap: pstratum isolation failed to start for package {}, script {label}: {error:#}",
                    self.package_name
                );
                Ok(None)
            }
        }
    }
}
