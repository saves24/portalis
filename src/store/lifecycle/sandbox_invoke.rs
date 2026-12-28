//! Sandbox lifecycle invocation and service action handling.

mod accounts;
mod runtime;

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Instant;

use super::ownership::{
    add_bind, host_loader, host_multiarch, host_perl_directories, multiarch_dirs,
    relax_stage_ownership, restore_stage_ownership,
};
use super::sandbox::Sandbox;
use super::types::*;
use crate::util::bwrap;

/// Syscalls blocked for lifecycle scripts: kernel module loading, BPF, perf
/// events, userfaultfd, keyring operations, reboot, swap, and mount control.
const LIFECYCLE_BLOCKED_SYSCALLS: &[i64] = &[
    libc::SYS_kexec_load,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_open_by_handle_at,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_keyctl,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
];

/// Cached probe result: whether bwrap plus the kernel accept `--seccomp`.
static LIFECYCLE_SECCOMP_AVAILABLE: OnceLock<bool> = OnceLock::new();

/// Creates a memfd holding the raw cBPF lifecycle seccomp filter and rewinds
/// it to the start. The fd is created without CLOEXEC so the bwrap child
/// inherits it; the caller closes it once the child has exited.
fn lifecycle_seccomp_memfd() -> std::io::Result<i32> {
    let filter = crate::runtime::seccomp::build_filter(LIFECYCLE_BLOCKED_SYSCALLS);
    let bytes = crate::runtime::seccomp::filter_bytes(&filter);
    // SAFETY: `name` is a valid NUL-terminated C string and flags is 0.
    let fd = unsafe { libc::memfd_create(c"portalis-lifecycle-seccomp".as_ptr(), 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let result = (|| -> std::io::Result<()> {
        let mut written = 0usize;
        while written < bytes.len() {
            // SAFETY: `bytes.as_ptr().add(written)` points into the buffer and
            // the length is bounded by the remaining bytes.
            let written_now = unsafe {
                libc::write(
                    fd,
                    bytes.as_ptr().add(written).cast::<std::ffi::c_void>(),
                    bytes.len() - written,
                )
            };
            if written_now < 0 {
                return Err(std::io::Error::last_os_error());
            }
            written += written_now as usize;
        }
        // SAFETY: rewinding the memfd to the start for bwrap.
        if unsafe { libc::lseek(fd, 0, libc::SEEK_SET) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    })();
    if result.is_err() {
        // SAFETY: closing the memfd we just created after a write failure.
        unsafe { libc::close(fd) };
    }
    result.map(|()| fd)
}

/// Probes (once per process, cached in a `OnceLock`) whether bwrap and the
/// kernel support `--seccomp` using the same unshare wrapping as lifecycle
/// fallbacks. Warns once on failure and never blocks the install.
fn lifecycle_seccomp_available(unshare: &Option<PathBuf>) -> bool {
    *LIFECYCLE_SECCOMP_AVAILABLE.get_or_init(|| {
        let available = (|| -> bool {
            let bwrap = match crate::util::trusted_program("bwrap") {
                Some(program) => program,
                None => return false,
            };
            let fd = match lifecycle_seccomp_memfd() {
                Ok(fd) => fd,
                Err(_) => return false,
            };
            let args = vec![
                "--ro-bind".to_string(),
                "/".to_string(),
                "/".to_string(),
                "--seccomp".to_string(),
                fd.to_string(),
                "--".to_string(),
                "/bin/true".to_string(),
            ];
            let mut command = if let Some(unshare) = unshare {
                let mut command = Command::new(unshare);
                command
                    .arg("--user")
                    .arg("--map-users=0:0:4294967295")
                    .arg("--map-groups=0:0:4294967295")
                    .arg("--")
                    .arg(&bwrap)
                    .args(&args);
                command
            } else {
                let mut command = Command::new(&bwrap);
                command.arg("--unshare-all");
                command.args(&args);
                command
            };
            let status = command
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            // SAFETY: closing the probe memfd after the probe child exited.
            unsafe { libc::close(fd) };
            status.map(|status| status.success()).unwrap_or(false)
        })();
        if !available {
            crate::say!(
                "warning: seccomp is unavailable for lifecycle scripts; continuing without seccomp"
            );
        }
        available
    })
}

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
                .join("service-actions.log")
                .to_string_lossy()
                .to_string(),
            "/run/portalis-log/service-actions.log",
        );
        bwrap::bind(
            &mut args_cmd,
            self.runlog
                .join("ownership.log")
                .to_string_lossy()
                .to_string(),
            "/run/portalis-log/ownership.log",
        );
        bwrap::bind(
            &mut args_cmd,
            self.runlog
                .join("accounts.log")
                .to_string_lossy()
                .to_string(),
            "/run/portalis-log/accounts.log",
        );
        bwrap::bind(
            &mut args_cmd,
            self.runlog
                .join("statoverride.log")
                .to_string_lossy()
                .to_string(),
            "/run/portalis-log/statoverride.log",
        );
        bwrap::ro_bind(
            &mut args_cmd,
            self.shims.to_string_lossy().to_string(),
            "/shims",
        );
        bwrap::ro_bind(
            &mut args_cmd,
            self.scripts.to_string_lossy().to_string(),
            "/scripts",
        );
        bwrap::ro_bind(&mut args_cmd, "/usr/bin", "/host-tools/bin");
        bwrap::ro_bind(&mut args_cmd, "/usr/sbin", "/host-tools/sbin");
        bwrap::symlink(&mut args_cmd, "/host-tools/bin", "/bin");
        bwrap::symlink(&mut args_cmd, "/host-tools/sbin", "/sbin");
        let host_dpkg_data = Path::new("/usr/share/dpkg").is_dir();
        if host_dpkg_data {
            bwrap::dir(&mut args_cmd, "/host-tools/share");
            bwrap::dir(&mut args_cmd, "/host-tools/share/dpkg");
            bwrap::ro_bind(&mut args_cmd, "/usr/share/dpkg", "/host-tools/share/dpkg");
        }
        let mut perl_paths = Vec::new();
        for (host, guest) in host_perl_directories() {
            if guest.starts_with("/host-tools/share/") {
                bwrap::dir(&mut args_cmd, "/host-tools/share");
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
            ("/usr/lib", "/host-tools/lib"),
            ("/usr/lib64", "/host-tools/lib64"),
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
        let path_env = "/shims:/host-tools/bin:/host-tools/sbin:/usr/bin:/usr/sbin:/bin:/sbin";
        let library_path = if library_dirs.is_empty() {
            "/host-tools/lib".to_string()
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
            environment.push(("DPKG_DATADIR", "/host-tools/share/dpkg".to_string()));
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
            // The native path must never see --seccomp, so the fd and the
            // extended argument list are only built here, after
            // run_native_script has already returned None.
            let seccomp_fd = if lifecycle_seccomp_available(&unshare) {
                lifecycle_seccomp_memfd().ok()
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
}
