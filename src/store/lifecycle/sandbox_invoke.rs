//! Sandbox lifecycle invocation and service action handling.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use super::ownership::{
    add_bind, apply_ownership, ensure_stage_parent_confined, host_loader, host_multiarch,
    identity_database, multiarch_dirs, relax_stage_ownership, resolve_ownership,
    restore_stage_ownership,
};
use super::reconcile::{guest_to_host, host_to_guest, rootfs_from_bwrap_args};
use super::sandbox::Sandbox;
use super::types::*;

impl Sandbox {
    pub(super) fn invoke_with_sources(
        &mut self,
        wrapper: &str,
        source: &LifecycleScript,
        shell: &str,
        args: &[String],
        label: &str,
    ) -> Result<()> {
        self.script_counter += 1;
        let id = self.script_counter;
        let log_file = self.runlog.join(format!("script-{id}.log"));
        let is_wrapper = wrapper != source.body;
        let source_name = format!("source-{id}");
        let main_name = format!("main-{id}");
        let source_path = self.scripts.join(&source_name);
        fs::write(&source_path, source.body.as_bytes())?;
        fs::set_permissions(&source_path, fs::Permissions::from_mode(0o755))?;
        let main_path = self.scripts.join(&main_name);
        let main_body = if is_wrapper {
            wrapper.replacen(
                ". /portalis-script",
                &format!(". /scripts/{source_name}"),
                1,
            )
        } else {
            wrapper.to_string()
        };
        fs::write(&main_path, main_body.as_bytes())?;
        fs::set_permissions(&main_path, fs::Permissions::from_mode(0o755))?;
        let log_handle = fs::File::create(&log_file)?;
        let unshare = self.unshare.clone();
        let mut args_cmd = vec!["--die-with-parent".to_string(), "--new-session".to_string()];
        if unshare.is_some() {
            args_cmd.extend(
                [
                    "--unshare-ipc",
                    "--unshare-pid",
                    "--unshare-net",
                    "--unshare-uts",
                    "--unshare-cgroup",
                    "--unshare-cgroup-try",
                ]
                .into_iter()
                .map(str::to_string),
            );
        } else {
            args_cmd.push("--unshare-all".to_string());
        }
        args_cmd.extend(
            ["--clearenv", "--cap-drop", "ALL", "--tmpfs", "/"]
                .into_iter()
                .map(str::to_string),
        );
        add_bind(&mut args_cmd, &self.stage_root.join("etc"), "/etc", false);
        add_bind(&mut args_cmd, &self.stage_root.join("var"), "/var", false);
        add_bind(&mut args_cmd, &self.stage_root.join("usr"), "/usr", false);
        let handled = [
            "etc", "var", "usr", "proc", "dev", "sys", "run", "tmp", "bin", "sbin", "lib", "lib64",
        ];
        if let Ok(entries) = fs::read_dir(&self.stage_root) {
            let mut names: Vec<String> = entries
                .filter_map(|entry| entry.ok())
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| !handled.contains(&name.as_str()))
                .collect();
            names.sort();
            for name in names {
                let path = self.stage_root.join(&name);
                let metadata = fs::symlink_metadata(&path)?;
                if metadata.is_dir() && !metadata.file_type().is_symlink() {
                    add_bind(&mut args_cmd, &path, &format!("/{name}"), false);
                }
            }
        }
        for dir in [
            "/proc",
            "/dev",
            "/tmp",
            "/run",
            "/run/portalis-log",
            "/shims",
            "/host-tools",
            "/host-tools/bin",
            "/host-tools/sbin",
            "/root",
            "/home",
            "/scripts",
        ] {
            args_cmd.push("--dir".into());
            args_cmd.push(dir.into());
        }
        args_cmd.extend([
            "--proc".into(),
            "/proc".into(),
            "--dev".into(),
            "/dev".into(),
            "--tmpfs".into(),
            "/tmp".into(),
            "--tmpfs".into(),
            "/run".into(),
            "--dir".into(),
            "/run/portalis-log".into(),
            "--ro-bind".into(),
            self.runlog.to_string_lossy().to_string(),
            "/run/portalis-log".into(),
            "--bind".into(),
            self.runlog
                .join("service-actions.log")
                .to_string_lossy()
                .to_string(),
            "/run/portalis-log/service-actions.log".into(),
            "--bind".into(),
            self.runlog
                .join("ownership.log")
                .to_string_lossy()
                .to_string(),
            "/run/portalis-log/ownership.log".into(),
            "--ro-bind".into(),
            self.shims.to_string_lossy().to_string(),
            "/shims".into(),
            "--ro-bind".into(),
            self.scripts.to_string_lossy().to_string(),
            "/scripts".into(),
            "--ro-bind".into(),
            "/usr/bin".into(),
            "/host-tools/bin".into(),
            "--ro-bind".into(),
            "/usr/sbin".into(),
            "/host-tools/sbin".into(),
            "--symlink".into(),
            "/host-tools/bin".into(),
            "/bin".into(),
            "--symlink".into(),
            "/host-tools/sbin".into(),
            "/sbin".into(),
        ]);
        let host_dpkg_data = Path::new("/usr/share/dpkg").is_dir();
        if host_dpkg_data {
            args_cmd.extend([
                "--dir".into(),
                "/host-tools/share".into(),
                "--dir".into(),
                "/host-tools/share/dpkg".into(),
                "--ro-bind".into(),
                "/usr/share/dpkg".into(),
                "/host-tools/share/dpkg".into(),
            ]);
        }
        let mut perl_paths = Vec::new();
        for (host, guest) in [
            ("/usr/share/perl", "/host-tools/share/perl"),
            ("/usr/share/perl5", "/host-tools/share/perl5"),
        ] {
            if Path::new(host).is_dir() {
                args_cmd.extend([
                    "--dir".into(),
                    "/host-tools/share".into(),
                    "--dir".into(),
                    guest.to_string(),
                    "--ro-bind".into(),
                    host.to_string(),
                    guest.to_string(),
                ]);
                perl_paths.push(guest.to_string());
            }
        }
        if let Some(multiarch) = host_multiarch() {
            for (host, guest) in [
                (
                    format!("/usr/lib/{multiarch}/perl-base"),
                    format!("/host-tools/lib/{multiarch}/perl-base"),
                ),
                (
                    format!("/usr/lib/{multiarch}/perl5"),
                    format!("/host-tools/lib/{multiarch}/perl5"),
                ),
                (
                    format!("/usr/lib/{multiarch}/perl"),
                    format!("/host-tools/lib/{multiarch}/perl"),
                ),
            ] {
                if Path::new(&host).is_dir() {
                    perl_paths.push(guest);
                }
            }
            for kind in ["perl", "perl5"] {
                if let Ok(entries) = fs::read_dir(format!("/usr/lib/{multiarch}/{kind}")) {
                    for entry in entries.flatten() {
                        if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                            if let Some(name) = entry.file_name().to_str() {
                                perl_paths
                                    .push(format!("/host-tools/lib/{multiarch}/{kind}/{name}"));
                            }
                        }
                    }
                }
            }
            if let Ok(entries) = fs::read_dir("/usr/share/perl") {
                for entry in entries.flatten() {
                    if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                        if let Some(name) = entry.file_name().to_str() {
                            perl_paths.push(format!("/host-tools/share/perl/{name}"));
                        }
                    }
                }
            }
        }
        if let Some(multiarch) = host_multiarch() {
            args_cmd.extend([
                "--dir".into(),
                "/lib".into(),
                "--dir".into(),
                format!("/lib/{multiarch}"),
                "--ro-bind".into(),
                format!("/lib/{multiarch}"),
                format!("/lib/{multiarch}"),
                "--dir".into(),
                "/host-tools/lib".into(),
                "--ro-bind".into(),
                "/usr/lib".into(),
                "/host-tools/lib".into(),
            ]);
        }
        if let Some(loader) = host_loader(&multiarch_dirs()) {
            if let Some(parent) = Path::new(&loader.target).parent() {
                args_cmd.push("--dir".into());
                args_cmd.push(parent.to_string_lossy().to_string());
            }
            args_cmd.push("--ro-bind".into());
            args_cmd.push(loader.source.to_string_lossy().to_string());
            args_cmd.push(loader.target);
        } else if Path::new("/lib64").exists() {
            args_cmd.extend([
                "--dir".into(),
                "/lib64".into(),
                "--ro-bind".into(),
                "/lib64".into(),
                "/lib64".into(),
            ]);
        }
        let path_env = "/shims:/host-tools/bin:/host-tools/sbin:/usr/bin:/usr/sbin:/bin:/sbin";
        let library_path = host_multiarch()
            .map(|arch| format!("/host-tools/lib:/lib/{arch}"))
            .unwrap_or_else(|| "/host-tools/lib".to_string());
        let mut environment = vec![
            ("PATH", path_env.to_string()),
            ("HOME", "/root".to_string()),
            ("TMPDIR", "/tmp".to_string()),
            ("LC_ALL", "C".to_string()),
            ("LANG", "C".to_string()),
            ("DEBIAN_FRONTEND", "noninteractive".to_string()),
            ("LD_LIBRARY_PATH", library_path),
            ("PORTALIS_STORE_ROOT", "/".to_string()),
            ("DPKG_ROOT", "/".to_string()),
            ("DPKG_MAINTSCRIPT_NAME", label.to_string()),
            ("DPKG_MAINTSCRIPT_PACKAGE", self.package_name.clone()),
        ];
        if host_dpkg_data {
            environment.push(("DPKG_DATADIR", "/host-tools/share/dpkg".to_string()));
        }
        if !perl_paths.is_empty() {
            environment.push(("PERL5LIB", perl_paths.join(":")));
        }
        for (key, value) in &environment {
            args_cmd.push("--setenv".into());
            args_cmd.push((*key).into());
            args_cmd.push(value.clone());
        }
        args_cmd.push("--chdir".into());
        args_cmd.push("/".into());
        args_cmd.push("--".into());
        args_cmd.push(shell.into());
        args_cmd.push(format!("/scripts/{main_name}"));
        args_cmd.extend(args.iter().cloned());
        let started = Instant::now();
        let status = if let Some(status) = self.run_native_script(
            &args_cmd,
            shell,
            &main_name,
            args,
            &environment,
            &log_file,
            label,
        )? {
            status
        } else {
            let bwrap = crate::util::trusted_program("bwrap")
                .ok_or_else(|| anyhow::anyhow!("bwrap is not available"))?;
            crate::say!(
                "lifecycle  fallback bubblewrap: native pstratum rootfs isolation was unavailable for package {}, script {label}",
                self.package_name
            );
            let mut command = if let Some(unshare) = unshare {
                let mut command = Command::new(unshare);
                command
                    .arg("--user")
                    .arg("--map-users=0:0:4294967295")
                    .arg("--map-groups=0:0:4294967295")
                    .arg("--")
                    .arg(&bwrap)
                    .args(&args_cmd);
                command
            } else {
                let mut command = Command::new(&bwrap);
                command.args(&args_cmd);
                command
            };
            let ownership = relax_stage_ownership(&self.stage_root)?;
            let status = command
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::from(log_handle.try_clone()?))
                .stderr(Stdio::from(log_handle))
                .status();
            restore_stage_ownership(&self.stage_root, &ownership)?;
            status.with_context(|| format!("starting bwrap for {label}"))?
        };
        let elapsed = started.elapsed();
        let log_text = fs::read_to_string(&log_file).unwrap_or_default();
        let actions = self.take_service_actions();
        for action in &actions {
            crate::say!("service request intercepted: {action}");
        }
        if !status.success() {
            let tail: String = log_text
                .lines()
                .rev()
                .take(12)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            bail!(
                "package script {label} failed (status {:?}, {:?}):\n{}",
                status.code(),
                elapsed,
                tail
            );
        }
        self.apply_recorded_ownership()?;
        crate::say!("lifecycle  script {label} {}ms", elapsed.as_millis());
        Ok(())
    }

    pub(super) fn materialize_cas_runtime(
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
    pub(super) fn run_native_script(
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
        let config = crate::runtime::isolation::IsolationConfig::rootfs(spec, true);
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

    pub(super) fn apply_recorded_ownership(&mut self) -> Result<()> {
        let path = self.runlog.join("ownership.log");
        let text = fs::read_to_string(&path).unwrap_or_default();
        if text.trim().is_empty() {
            return Ok(());
        }
        let passwd = identity_database(&self.stage_root, "etc/passwd", "/etc/passwd")?;
        let group = identity_database(&self.stage_root, "etc/group", "/etc/group")?;
        for line in text.lines() {
            let mut parts = line.splitn(4, '\t');
            let action = parts.next().unwrap_or("");
            let recursive = parts.next() == Some("1");
            let spec = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            if target.is_empty()
                || !target.starts_with('/')
                || target.chars().any(char::is_control)
                || target.split('/').any(|part| part == "..")
            {
                anyhow::bail!("package script requested an invalid chown path: {target:?}");
            }
            let destination = self.stage_root.join(target.trim_start_matches('/'));
            if fs::symlink_metadata(&destination).is_err() {
                continue;
            }
            ensure_stage_parent_confined(&self.stage_root, &destination)?;
            let (uid, gid) = resolve_ownership(action, spec, &passwd, &group)?;
            apply_ownership(&destination, uid, gid, recursive)?;
        }
        fs::write(&path, b"")?;
        Ok(())
    }

    pub(super) fn take_service_actions(&mut self) -> Vec<String> {
        let path = self.runlog.join("service-actions.log");
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            return self.service_actions.clone();
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return self.service_actions.clone();
        }
        if let Ok(text) = fs::read_to_string(&path) {
            let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
            self.service_actions.append(&mut lines);
            if let Ok(file) = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)
            {
                let _ = file.set_len(0);
            }
        }
        self.service_actions.clone()
    }
}
