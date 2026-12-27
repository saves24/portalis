//! Lifecycle sandbox construction and command execution.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Instant;

use super::ownership::{host_perl_directories, interpreter_path};
use super::reconcile::{add_host_tool_link, ensure_real_dir};
use super::runtime_available;
use super::types::*;

pub(super) struct Sandbox {
    pub(super) _work: tempfile::TempDir,
    pub(super) stage_root: PathBuf,
    pub(super) package_name: String,
    pub(super) shims: PathBuf,
    pub(super) runlog: PathBuf,
    pub(super) scripts: PathBuf,
    pub(super) script_counter: usize,
    pub(super) service_actions: Vec<String>,
    pub(super) trigger_ms: u128,
    pub(super) temporary_links: Vec<PathBuf>,
    pub(super) temporary_dirs: Vec<PathBuf>,
    pub(super) temporary_files: Vec<PathBuf>,
    pub(super) unshare: Option<PathBuf>,
    pub(super) cas_root: PathBuf,
    pub(super) debconf_package: Option<String>,
    pub(super) debconf_templates: Option<String>,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        self.cleanup_temporary_links();
    }
}

impl Sandbox {
    pub(super) fn new(
        paths: &crate::paths::Paths,
        stage_root: &Path,
        package_name: &str,
        command_links: &[(String, String)],
    ) -> Result<Self> {
        if !runtime_available() {
            bail!(
                "package scripts require pstratum rootfs isolation or bubblewrap to execute in a controlled container"
            );
        }
        let work = tempfile::tempdir_in(paths.state_dir())
            .context("creating a package script work directory")?;
        let shims = work.path().join("shims");
        let runlog = work.path().join("runlog");
        let scripts = work.path().join("scripts");
        fs::create_dir_all(&shims)?;
        fs::create_dir_all(&runlog)?;
        fs::create_dir_all(&scripts)?;
        let actions = runlog.join("service-actions.log");
        drop(crate::util::create_private(&actions)?);
        for name in [
            "systemctl",
            "service",
            "invoke-rc.d",
            "deb-systemd-helper",
            "deb-systemd-invoke",
            "update-rc.d",
            "chkconfig",
            "rc-update",
            "rc-service",
            "systemd-run",
        ] {
            let path = shims.join(name);
            let body = format!(
                "#!/bin/sh\nprintf '%s %s\\n' '{name}' \"$*\" >> /run/portalis-log/service-actions.log\nfor arg in \"$@\"; do\n  case \"$arg\" in\n    is-enabled|was-enabled) exit 1 ;;\n    is-active|status) exit 3 ;;\n  esac\ndone\nexit 0\n"
            );
            fs::write(&path, body)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        }
        let ownership_log = runlog.join("ownership.log");
        fs::write(&ownership_log, b"")?;
        for (name, action) in [("chown", "u"), ("chgrp", "g")] {
            let path = shims.join(name);
            let body = format!(
                "#!/bin/sh\nset -e\nrecursive=0\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --) shift; break ;;\n    -R|--recursive) recursive=1; shift ;;\n    -*) shift ;;\n    *) break ;;\n  esac\ndone\nif [ $# -lt 2 ]; then echo \"{name}: missing operand\" >&2; exit 1; fi\nspec=\"$1\"; shift\nfor path in \"$@\"; do\n  if [ ! -e \"$path\" ] && [ ! -L \"$path\" ]; then echo \"{name}: cannot access '$path'\" >&2; exit 1; fi\n  printf '%s\\t%s\\t%s\\t%s\\n' '{action}' \"$recursive\" \"$spec\" \"$path\" >> /run/portalis-log/ownership.log\ndone\n"
            );
            fs::write(&path, body)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        }
        for dir in ["etc", "var", "usr"] {
            ensure_real_dir(&stage_root.join(dir))?;
        }
        let mut temporary_links = Vec::new();
        let mut temporary_dirs = Vec::new();
        let mut temporary_files = Vec::new();
        for name in ["passwd", "group", "nsswitch.conf"] {
            let staged = stage_root.join("etc").join(name);
            let host = Path::new("/etc").join(name);
            if fs::symlink_metadata(&staged).is_err() && host.is_file() {
                fs::copy(&host, &staged)
                    .with_context(|| format!("copying /etc/{name} into the stage root"))?;
                fs::set_permissions(&staged, fs::Permissions::from_mode(0o644))?;
                temporary_files.push(staged);
            }
        }
        let usr_bin = stage_root.join("usr/bin");
        if let Ok(metadata) = fs::symlink_metadata(&usr_bin) {
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                let perl = usr_bin.join("perl");
                if fs::symlink_metadata(&perl).is_err() && Path::new("/usr/bin/perl").is_file() {
                    std::os::unix::fs::symlink("/host-tools/bin/perl", &perl)?;
                    temporary_links.push(perl);
                }
            }
        }
        if Path::new("/usr/bin/perl").is_file() {
            for (_host, guest) in host_perl_directories() {
                let relative = guest
                    .strip_prefix("/host-tools/")
                    .map(|rest| format!("usr/{rest}"))
                    .unwrap_or_else(|| guest.clone());
                add_host_tool_link(
                    stage_root,
                    &relative,
                    &guest,
                    &mut temporary_links,
                    &mut temporary_dirs,
                )?;
            }
        }
        for (relative, target) in command_links {
            let path = Path::new(relative);
            if path.is_absolute()
                || path
                    .components()
                    .any(|component| !matches!(component, std::path::Component::Normal(_)))
                || !Path::new(target).is_absolute()
            {
                continue;
            }
            add_host_tool_link(
                stage_root,
                relative,
                target,
                &mut temporary_links,
                &mut temporary_dirs,
            )?;
        }
        let unshare = crate::util::trusted_program("unshare").filter(|path| {
            std::process::Command::new(path)
                .args([
                    "--user",
                    "--map-users=0:0:4294967295",
                    "--map-groups=0:0:4294967295",
                    "--",
                    "/bin/true",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|status| status.success())
                .unwrap_or(false)
        });
        Ok(Self {
            _work: work,
            stage_root: stage_root.to_path_buf(),
            package_name: package_name.to_string(),
            shims,
            runlog,
            scripts,
            script_counter: 0,
            service_actions: Vec::new(),
            trigger_ms: 0,
            temporary_links,
            temporary_dirs,
            temporary_files,
            unshare,
            cas_root: crate::store::layout::cas(paths),
            debconf_package: None,
            debconf_templates: None,
        })
    }

    pub(super) fn set_debconf(&mut self, package: &str, templates: Option<&str>) {
        self.debconf_package = Some(package.to_string());
        self.debconf_templates = templates.map(str::to_string);
    }

    pub(super) fn cleanup_temporary_links(&mut self) {
        while let Some(path) = self.temporary_links.pop() {
            if fs::symlink_metadata(&path)
                .map(|metadata| metadata.file_type().is_symlink())
                .unwrap_or(false)
            {
                let _ = fs::remove_file(&path);
            }
        }
        while let Some(path) = self.temporary_dirs.pop() {
            let _ = fs::remove_dir(&path);
        }
        while let Some(path) = self.temporary_files.pop() {
            let _ = fs::remove_file(&path);
        }
    }

    pub(super) fn run_script(
        &mut self,
        script: &LifecycleScript,
        args: &[String],
        forced_interpreter: Option<&str>,
    ) -> Result<()> {
        let body = script.body.clone();
        let interpreter = forced_interpreter
            .map(str::to_string)
            .or_else(|| script.interpreter.clone());
        let shell = interpreter_path(interpreter.as_deref())?;
        let args = args.to_vec();
        self.invoke(&body, interpreter.as_deref(), &shell, &args, &script.name)
    }

    pub(super) fn run_trigger(&mut self, script: &LifecycleScript, args: &[String]) -> Result<()> {
        let started = Instant::now();
        self.run_script(script, args, None)?;
        self.trigger_ms += started.elapsed().as_millis();
        Ok(())
    }

    pub(super) fn recorded_services(&self) -> Vec<String> {
        self.service_actions.clone()
    }

    pub(super) fn run_install_function(
        &mut self,
        install: &LifecycleScript,
        function: &str,
        args: &[String],
    ) -> Result<()> {
        // The install script is mounted as /portalis-script; run a wrapper
        // that sources it and calls the requested Arch install function.
        let wrapper = format!(
            "set -e\n. /portalis-script\nif command -v {function} >/dev/null 2>&1; then {function} \"$@\"; fi\n"
        );
        self.invoke_arch(&wrapper, install, args, function)
    }

    pub(super) fn invoke_arch(
        &mut self,
        wrapper: &str,
        install: &LifecycleScript,
        args: &[String],
        label: &str,
    ) -> Result<()> {
        let interpreter = interpreter_path(install.interpreter.as_deref())?;
        self.invoke_with_sources(wrapper, install, &interpreter, args, label)
    }

    pub(super) fn run_command(&mut self, command: &str, args: &[String]) -> Result<()> {
        let body = format!("#!/bin/sh\nset -e\nexec {command} \"$@\"\n");
        let script = LifecycleScript {
            name: "arch-hook".to_string(),
            interpreter: Some("#!/bin/sh".to_string()),
            body,
        };
        self.run_script(&script, args, Some("/bin/sh"))
    }

    pub(super) fn invoke(
        &mut self,
        body: &str,
        interpreter: Option<&str>,
        shell: &str,
        args: &[String],
        label: &str,
    ) -> Result<()> {
        let script = LifecycleScript {
            name: label.to_string(),
            interpreter: interpreter.map(str::to_string),
            body: body.to_string(),
        };
        self.invoke_with_sources(body, &script, shell, args, label)
    }
}
