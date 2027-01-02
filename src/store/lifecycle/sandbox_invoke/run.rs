//! Sandbox lifecycle execution methods.

use anyhow::{Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

use super::super::host::{
    DEBCONF_MOUNT, HOST_SHARE_FULL, HOST_TOOLS_BIN, HOST_TOOLS_ROOT, HOST_TOOLS_SBIN,
    HOST_TOOLS_SHARE, SCRIPTS_MOUNT, SHIMS_MOUNT,
};
use super::super::ownership::{
    add_bind, host_loader, host_multiarch, host_perl_directories, multiarch_dirs,
    relax_stage_ownership, restore_stage_ownership,
};
use super::super::sandbox::Sandbox;
use super::super::types::*;
use super::seccomp;
use crate::util::bwrap;

impl Sandbox {
    pub(crate) fn invoke_with_sources(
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
        let main_name = match self.debconf_package.as_deref() {
            Some(package) => {
                if let Some(templates) = self.debconf_templates.as_deref() {
                    let templates_path = self.scripts.join(format!("{package}.templates"));
                    fs::write(&templates_path, templates.as_bytes())?;
                    fs::set_permissions(&templates_path, fs::Permissions::from_mode(0o644))?;
                }
                format!("{package}.{label}")
            }
            None => format!("main-{id}"),
        };
        let source_path = self.scripts.join(&source_name);
        fs::write(&source_path, source.body.as_bytes())?;
        fs::set_permissions(&source_path, fs::Permissions::from_mode(0o755))?;
        let main_path = self.scripts.join(&main_name);
        let main_body = if is_wrapper {
            wrapper.replacen(
                ". /portalis-script",
                &format!(". {SCRIPTS_MOUNT}/{source_name}"),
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
            SHIMS_MOUNT,
            HOST_TOOLS_ROOT,
            HOST_TOOLS_BIN,
            HOST_TOOLS_SBIN,
            HOST_SHARE_FULL,
            "/root",
            "/home",
            SCRIPTS_MOUNT,
        ] {
            bwrap::dir(&mut args_cmd, dir);
        }
        bwrap::proc(&mut args_cmd, "/proc");
        bwrap::dev(&mut args_cmd, "/dev");
        bwrap::tmpfs(&mut args_cmd, "/tmp");
        bwrap::tmpfs(&mut args_cmd, "/run");
        bwrap::dir(&mut args_cmd, "/run/portalis-log");
        bwrap::ro_bind(
            &mut args_cmd,
            self.runlog.to_string_lossy().to_string(),
            "/run/portalis-log",
        );
        bwrap::bind(
            &mut args_cmd,
            self.runlog
                .join("intercept.log")
                .to_string_lossy()
                .to_string(),
            "/run/portalis-log/intercept.log",
        );
        if let Some(debconf) = &self.host.debconf_state {
            bwrap::dir(&mut args_cmd, DEBCONF_MOUNT);
            bwrap::bind(
                &mut args_cmd,
                debconf.to_string_lossy().to_string(),
                DEBCONF_MOUNT,
            );
        }
        bwrap::ro_bind(
            &mut args_cmd,
            self.shims.to_string_lossy().to_string(),
            SHIMS_MOUNT,
        );
        bwrap::ro_bind(
            &mut args_cmd,
            self.scripts.to_string_lossy().to_string(),
            SCRIPTS_MOUNT,
        );
        bwrap::ro_bind(&mut args_cmd, "/usr/bin", HOST_TOOLS_BIN);
        bwrap::ro_bind(&mut args_cmd, "/usr/sbin", HOST_TOOLS_SBIN);
        bwrap::ro_bind(&mut args_cmd, "/usr/share", HOST_SHARE_FULL);
        if self.host.host_debconf {
            bwrap::dir(&mut args_cmd, HOST_TOOLS_SHARE);
            bwrap::dir(&mut args_cmd, format!("{HOST_TOOLS_SHARE}/debconf"));
            bwrap::ro_bind(
                &mut args_cmd,
                "/usr/share/debconf",
                format!("{HOST_TOOLS_SHARE}/debconf"),
            );
            bwrap::ro_bind(
                &mut args_cmd,
                self.shims
                    .join("debconf.conf")
                    .to_string_lossy()
                    .to_string(),
                format!("{HOST_TOOLS_SHARE}/debconf/debconf.conf"),
            );
        }
        bwrap::symlink(&mut args_cmd, HOST_TOOLS_BIN, "/bin");
        bwrap::symlink(&mut args_cmd, HOST_TOOLS_SBIN, "/sbin");
        let host_dpkg_data = Path::new("/usr/share/dpkg").is_dir();
        if host_dpkg_data {
            bwrap::dir(&mut args_cmd, HOST_TOOLS_SHARE);
            bwrap::dir(&mut args_cmd, format!("{HOST_TOOLS_SHARE}/dpkg"));
            bwrap::ro_bind(
                &mut args_cmd,
                "/usr/share/dpkg",
                format!("{HOST_TOOLS_SHARE}/dpkg"),
            );
        }
        let mut perl_paths = Vec::new();
        for (host, guest) in host_perl_directories() {
            if guest.starts_with(&format!("{HOST_TOOLS_SHARE}/")) {
                bwrap::dir(&mut args_cmd, HOST_TOOLS_SHARE);
                bwrap::dir(&mut args_cmd, guest.clone());
                bwrap::ro_bind(&mut args_cmd, host.clone(), guest.clone());
                perl_paths.push(guest);
            } else {
                perl_paths.push(guest);
            }
        }
        if let Some(multiarch) = host_multiarch() {
            for kind in ["perl", "perl5"] {
                if let Ok(entries) = fs::read_dir(format!("/usr/lib/{multiarch}/{kind}")) {
                    for entry in entries.flatten() {
                        if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                            if let Some(name) = entry.file_name().to_str() {
                                perl_paths.push(format!(
                                    "{HOST_TOOLS_ROOT}/lib/{multiarch}/{kind}/{name}"
                                ));
                            }
                        }
                    }
                }
            }
            if let Ok(entries) = fs::read_dir("/usr/share/perl") {
                for entry in entries.flatten() {
                    if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                        if let Some(name) = entry.file_name().to_str() {
                            perl_paths.push(format!("{HOST_TOOLS_SHARE}/perl/{name}"));
                        }
                    }
                }
            }
        }
        if let Some(multiarch) = host_multiarch() {
            bwrap::dir(&mut args_cmd, "/lib");
            bwrap::dir(&mut args_cmd, format!("/lib/{multiarch}"));
            bwrap::ro_bind(
                &mut args_cmd,
                format!("/lib/{multiarch}"),
                format!("/lib/{multiarch}"),
            );
        }
        let mut library_dirs = Vec::new();
        for (host, guest) in [
            ("/usr/lib", format!("{HOST_TOOLS_ROOT}/lib").as_str()),
            ("/usr/lib64", format!("{HOST_TOOLS_ROOT}/lib64").as_str()),
        ] {
            if Path::new(host).is_dir() {
                bwrap::dir(&mut args_cmd, guest);
                bwrap::ro_bind(&mut args_cmd, host, guest);
                library_dirs.push(guest.to_string());
            }
        }
        if let Some(multiarch) = host_multiarch() {
            library_dirs.push(format!("/lib/{multiarch}"));
        }
        if let Some(loader) = host_loader(&multiarch_dirs()) {
            if let Some(parent) = Path::new(&loader.target).parent() {
                bwrap::dir(&mut args_cmd, parent.to_string_lossy().to_string());
            }
            bwrap::ro_bind(
                &mut args_cmd,
                loader.source.to_string_lossy().to_string(),
                loader.target,
            );
        } else if Path::new("/lib64").exists() {
            bwrap::dir(&mut args_cmd, "/lib64");
            bwrap::ro_bind(&mut args_cmd, "/lib64", "/lib64");
        }
        let path_env = format!(
            "{SHIMS_MOUNT}:{HOST_TOOLS_BIN}:{HOST_TOOLS_SBIN}:/usr/bin:/usr/sbin:/bin:/sbin"
        );
        let library_path = if library_dirs.is_empty() {
            format!("{HOST_TOOLS_ROOT}/lib")
        } else {
            library_dirs.join(":")
        };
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
            environment.push(("DPKG_DATADIR", format!("{HOST_TOOLS_SHARE}/dpkg")));
        }
        if !perl_paths.is_empty() {
            environment.push(("PERL5LIB", perl_paths.join(":")));
        }
        for (key, value) in &environment {
            bwrap::setenv(&mut args_cmd, *key, value.clone());
        }
        bwrap::chdir(&mut args_cmd, "/");
        args_cmd.push("--".into());
        args_cmd.push(shell.into());
        args_cmd.push(format!("{SCRIPTS_MOUNT}/{main_name}"));
        args_cmd.extend(args.iter().cloned());
        self.reset_intercept_log();
        let started = Instant::now();
        let status = {
            let bwrap = crate::util::trusted_program("bwrap")
                .ok_or_else(|| anyhow::anyhow!("bwrap is not available"))?;
            crate::say!(
                "lifecycle  fallback bubblewrap: native rootfs isolation was unavailable for package {}, script {label}",
                self.package_name
            );
            // The native path must never see --seccomp, so the fd and the
            // extended argument list are only built here, after
            // run_native_script has already returned None.
            let seccomp_fd = if seccomp::lifecycle_seccomp_available(&unshare) {
                seccomp::lifecycle_seccomp_memfd().ok()
            } else {
                None
            };
            let mut fallback_args = args_cmd.clone();
            if let Some(fd) = seccomp_fd {
                let separator = fallback_args
                    .iter()
                    .position(|arg| arg == "--")
                    .unwrap_or(fallback_args.len());
                fallback_args.splice(
                    separator..separator,
                    ["--seccomp".to_string(), fd.to_string()],
                );
            }
            let mut command = if let Some(unshare) = unshare {
                let mut command = Command::new(unshare);
                command
                    .arg("--user")
                    .arg("--map-users=0:0:4294967295")
                    .arg("--map-groups=0:0:4294967295")
                    .arg("--")
                    .arg(&bwrap)
                    .args(&fallback_args);
                command
            } else {
                let mut command = Command::new(&bwrap);
                command.args(&fallback_args);
                command
            };
            let ownership = relax_stage_ownership(&self.stage_root)?;
            let status = command
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::from(log_handle.try_clone()?))
                .stderr(Stdio::from(log_handle))
                .status();
            if let Some(fd) = seccomp_fd {
                // SAFETY: closing the seccomp memfd after bwrap has exited.
                unsafe { libc::close(fd) };
            }
            restore_stage_ownership(&self.stage_root, &ownership)?;
            status.with_context(|| format!("starting bwrap for {label}"))?
        };
        let elapsed = started.elapsed();
        let log_text = fs::read_to_string(&log_file).unwrap_or_default();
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
            let status_hint = match status.code() {
                Some(127) => " (required host command not found)",
                Some(126) => " (required host command is not executable)",
                _ => "",
            };
            crate::util::warn(format_args!(
                "package script {label} failed{status_hint} (status {:?}, {:?}):\n{}",
                status.code(),
                elapsed,
                tail
            ));
        }
        self.drain_intercept_log();
        crate::say!("lifecycle  script {label} {}ms", elapsed.as_millis());
        Ok(())
    }
}
