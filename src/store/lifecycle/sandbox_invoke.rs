//! Sandbox lifecycle invocation and service action handling.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use super::ownership::{
    add_bind, apply_ownership, ensure_stage_parent_confined, host_loader, host_multiarch,
    host_perl_directories, identity_database, multiarch_dirs, relax_stage_ownership,
    resolve_ownership, restore_stage_ownership,
};
use super::reconcile::{guest_to_host, host_to_guest, rootfs_from_bwrap_args};
use super::sandbox::Sandbox;
use super::types::*;
use crate::util::bwrap;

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

    pub(super) fn apply_recorded_accounts(&mut self) -> Result<()> {
        use std::io::Write as _;

        fn valid_name(value: &str) -> bool {
            !value.is_empty()
                && value.len() <= 32
                && !value.starts_with('-')
                && value != "."
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        }

        fn valid_path(value: &str) -> bool {
            value.starts_with('/')
                && !value.chars().any(|c| c.is_control() || c.is_whitespace())
                && !value.contains('"')
                && !value.contains('\\')
                && !value.split('/').any(|part| part == "..")
        }

        fn parse_id(value: &str, label: &str) -> Result<u32> {
            let id: u32 = value.parse().ok().ok_or_else(|| {
                anyhow::anyhow!("invalid {label} in lifecycle account log: {value:?}")
            })?;
            if id == 0 || id >= 65535 {
                bail!("invalid {label} in lifecycle account log: {id}");
            }
            Ok(id)
        }

        let path = self.runlog.join("accounts.log");
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
        };
        if text.trim().is_empty() {
            return Ok(());
        }

        let mut groups: std::collections::BTreeMap<String, u32> = std::collections::BTreeMap::new();
        let mut users: std::collections::BTreeMap<String, (u32, u32, String, String, String)> =
            std::collections::BTreeMap::new();
        for line in text.lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["group", name, gid] => {
                    if !valid_name(name) {
                        bail!("invalid group name in lifecycle account log: {name:?}");
                    }
                    let gid = parse_id(gid, "gid")?;
                    if let Some(existing) = groups.insert((*name).to_string(), gid) {
                        if existing != gid {
                            bail!("conflicting gid for group {name}: {existing} vs {gid}");
                        }
                    }
                }
                ["user", name, uid, gid, group, home, shell] => {
                    if !valid_name(name) || !valid_name(group) {
                        bail!("invalid user or group name in lifecycle account log");
                    }
                    let uid = parse_id(uid, "uid")?;
                    let gid = parse_id(gid, "gid")?;
                    if !valid_path(home) || !valid_path(shell) {
                        bail!("invalid home or shell in lifecycle account log for {name}");
                    }
                    let record = (
                        uid,
                        gid,
                        (*group).to_string(),
                        (*home).to_string(),
                        (*shell).to_string(),
                    );
                    if let Some(existing) = users.insert((*name).to_string(), record) {
                        if existing
                            != (
                                uid,
                                gid,
                                (*group).to_string(),
                                (*home).to_string(),
                                (*shell).to_string(),
                            )
                        {
                            bail!("conflicting account record for {name}");
                        }
                    }
                }
                _ => bail!("invalid lifecycle account log line: {line:?}"),
            }
        }

        let host_passwd = fs::read_to_string("/etc/passwd").context("reading host /etc/passwd")?;
        let host_group = fs::read_to_string("/etc/group").context("reading host /etc/group")?;
        let lookup = |entries: &str, name: &str, index: usize| -> Option<u32> {
            super::ownership::lookup_id(entries, name, index)
        };

        let mut rules = std::collections::BTreeSet::new();
        for (name, gid) in &groups {
            match lookup(&host_group, name, 2) {
                Some(actual) if actual == *gid => {}
                Some(actual) => {
                    bail!("host group {name} has gid {actual}, expected {gid}");
                }
                None => {
                    rules.insert(format!("g {name} {gid}"));
                }
            }
        }
        for (name, (uid, gid, group, home, shell)) in &users {
            if !groups.contains_key(group) {
                bail!("lifecycle account {name} references undeclared group {group}");
            }
            match lookup(&host_passwd, name, 2) {
                Some(actual) if actual == *uid => {
                    let actual_gid = super::ownership::lookup_id(&host_passwd, name, 3)
                        .ok_or_else(|| anyhow::anyhow!("host user {name} has no gid"))?;
                    if actual_gid != *gid {
                        bail!("host user {name} has gid {actual_gid}, expected {gid}");
                    }
                }
                Some(actual) => {
                    bail!("host user {name} has uid {actual}, expected {uid}");
                }
                None => {
                    rules.insert(format!("u {name} {uid}:{group} \"{name}\" {home} {shell}"));
                }
            }
        }

        if !rules.is_empty() {
            let mut rule_file = tempfile::NamedTempFile::new_in(self._work.path())?;
            for rule in &rules {
                writeln!(rule_file, "{rule}")?;
            }
            rule_file.flush()?;
            let Some(tool) = crate::util::trusted_program("systemd-sysusers") else {
                bail!("systemd-sysusers is not available; cannot create lifecycle accounts");
            };
            let output = Command::new(tool)
                .arg(rule_file.path())
                .output()
                .context("running systemd-sysusers for lifecycle accounts")?;
            if !output.status.success() {
                bail!(
                    "systemd-sysusers failed for lifecycle accounts: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
            drop(rule_file);
            let host_passwd =
                fs::read_to_string("/etc/passwd").context("reading host /etc/passwd")?;
            let host_group = fs::read_to_string("/etc/group").context("reading host /etc/group")?;
            for (name, gid) in &groups {
                if lookup(&host_group, name, 2) != Some(*gid) {
                    bail!("host group {name} was not created with gid {gid}");
                }
            }
            for (name, (uid, gid, _, _, _)) in &users {
                if lookup(&host_passwd, name, 2) != Some(*uid)
                    || lookup(&host_passwd, name, 3) != Some(*gid)
                {
                    bail!("host user {name} was not created with uid {uid} and gid {gid}");
                }
            }
        }
        Ok(())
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
