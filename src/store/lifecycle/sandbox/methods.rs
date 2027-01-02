//! Sandbox lifecycle methods.

use super::*;

impl Sandbox {
    pub(crate) fn new(
        paths: &crate::paths::Paths,
        stage_root: &Path,
        package_name: &str,
        command_links: &[(String, String)],
        format: PackageFormat,
        host_dependencies: &[String],
    ) -> Result<Self> {
        if !runtime_available() {
            bail!(
                "package scripts require native rootfs isolation or bubblewrap to execute in a controlled container"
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
        let intercept = runlog.join("intercept.log");
        drop(crate::util::create_private(&intercept)?);
        super::super::shims::install(&shims)?;
        let mut temporary_dirs = Vec::new();
        for dir in ["etc", "var", "usr"] {
            ensure_real_dir(&stage_root.join(dir))?;
        }
        for dir in [
            "etc/default",
            "etc/init.d",
            "var/log",
            "var/lib",
            "var/cache",
            "var/spool",
            "var/backups",
            "opt",
            "srv",
        ] {
            let path = stage_root.join(dir);
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    bail!(
                        "refusing a symlinked directory in the stage root: {}",
                        path.display()
                    );
                }
                Ok(metadata) if !metadata.is_dir() => {
                    bail!("stage root entry is not a directory: {}", path.display());
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir_all(&path)
                        .with_context(|| format!("creating stage directory {}", path.display()))?;
                    temporary_dirs.push(path);
                }
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("reading stage directory {}", path.display()));
                }
            }
        }
        let mut temporary_links = Vec::new();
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
        {
            let host = Path::new("/var/lib/dpkg/status");
            let staged = stage_root.join("var/lib/dpkg/status");
            let staged_parent = staged.parent().expect("staged dpkg status parent");
            if fs::symlink_metadata(&staged).is_err() {
                if let Ok(metadata) = fs::symlink_metadata(host) {
                    if metadata.is_file() && !metadata.file_type().is_symlink() {
                        fs::create_dir_all(staged_parent).with_context(|| {
                            format!("creating stage directory {}", staged_parent.display())
                        })?;
                        fs::copy(host, &staged)
                            .context("copying /var/lib/dpkg/status into the stage root")?;
                        fs::set_permissions(&staged, fs::Permissions::from_mode(0o644))?;
                        temporary_files.push(staged);
                    }
                }
            }
        }
        let usr_bin = stage_root.join("usr/bin");
        if let Ok(metadata) = fs::symlink_metadata(&usr_bin) {
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                let perl = usr_bin.join("perl");
                if fs::symlink_metadata(&perl).is_err() && Path::new("/usr/bin/perl").is_file() {
                    std::os::unix::fs::symlink(format!("{HOST_TOOLS_BIN}/perl"), &perl)?;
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
        let host = super::super::host::prepare(format, paths, &shims)?;
        for dir in &host.extra_dirs {
            ensure_real_dir(&stage_root.join(dir))?;
        }
        for (relative, target) in &host.stage_links {
            add_host_tool_link(
                stage_root,
                relative,
                target,
                &mut temporary_links,
                &mut temporary_dirs,
            )?;
        }
        for name in super::super::shims::ACCOUNT_COMMANDS {
            for dir in ["usr/sbin", "usr/bin"] {
                add_host_tool_link(
                    stage_root,
                    &format!("{dir}/{name}"),
                    &format!("{SHIMS_MOUNT}/{name}"),
                    &mut temporary_links,
                    &mut temporary_dirs,
                )?;
            }
        }
        super::super::host::copy_host_dependency_resources(
            stage_root,
            host_dependencies,
            &mut temporary_files,
            &mut temporary_dirs,
        )?;
        Ok(Self {
            _work: work,
            stage_root: stage_root.to_path_buf(),
            package_name: package_name.to_string(),
            shims,
            runlog,
            scripts,
            script_counter: 0,
            trigger_ms: 0,
            temporary_links,
            temporary_dirs,
            temporary_files,
            unshare,
            debconf_package: None,
            debconf_templates: None,
            host,
        })
    }

    pub(crate) fn set_debconf(&mut self, package: &str, templates: Option<&str>) {
        self.debconf_package = Some(package.to_string());
        self.debconf_templates = templates.map(str::to_string);
    }

    /// Whether the host debconf installation is being reused for this sandbox.
    pub(crate) fn host_debconf(&self) -> bool {
        self.host.host_debconf
    }

    pub(crate) fn set_debconf_config(&mut self, config: Option<&LifecycleScript>) -> Result<()> {
        if let (Some(package), Some(config)) = (self.debconf_package.as_ref(), config) {
            let path = self.scripts.join(format!("{package}.config"));
            fs::write(&path, &config.body)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        }
        Ok(())
    }

    pub(crate) fn cleanup_temporary_links(&mut self) {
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

    pub(crate) fn run_script(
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

    pub(crate) fn run_trigger(&mut self, script: &LifecycleScript, args: &[String]) -> Result<()> {
        let started = Instant::now();
        self.run_script(script, args, None)?;
        self.trigger_ms += started.elapsed().as_millis();
        Ok(())
    }

    pub(crate) fn run_install_function(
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

    pub(crate) fn invoke_arch(
        &mut self,
        wrapper: &str,
        install: &LifecycleScript,
        args: &[String],
        label: &str,
    ) -> Result<()> {
        let interpreter = interpreter_path(install.interpreter.as_deref())?;
        self.invoke_with_sources(wrapper, install, &interpreter, args, label)
    }

    pub(crate) fn invoke(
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
