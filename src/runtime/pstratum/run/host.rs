//! Host-view launch and privileged executable preparation.

use crate::config::absolute;
use crate::exec::{validate_execution_plan_mode, ExecutableFormat, ExecutionPlan};
use crate::inspect::store_library_dirs;
use crate::protection;
use crate::record::PstratumConfig;
use crate::store_manifest;
use anyhow::{bail, Context, Result};
use std::fs;

use super::conflicts::resolve_target;
use super::privileged::{prepare_privileged_executable, validate_privileged_interpreter};
use super::supervise::supervise_child;

pub(crate) fn run_host_view(config: &PstratumConfig, target: &str, args: &[String]) -> Result<i32> {
    use std::os::unix::process::CommandExt;
    let root = absolute(&config.root, "store root")?;
    let root = fs::canonicalize(&root)
        .with_context(|| format!("resolving store root {}", root.display()))?;
    let (executable, relative) = resolve_target(&root, target)?;
    let metadata = store_manifest::execution_metadata(&root, &relative)?;
    let privileged_target = metadata
        .as_ref()
        .is_some_and(store_manifest::ExecutionMetadata::has_privilege);
    if privileged_target && unsafe { libc::geteuid() } != 0 {
        bail!("user-scope containers cannot run privileged store targets");
    }
    let privileged_invocation = unsafe { libc::geteuid() } == 0 && unsafe { libc::getuid() } != 0;
    let dependency_roots: Vec<std::path::PathBuf> = Vec::new();
    let (plan, keep_files, format) = validate_execution_plan_mode(
        &root,
        &dependency_roots,
        &executable,
        privileged_invocation || privileged_target,
    )?;
    if privileged_target
        && !matches!(
            format,
            ExecutableFormat::StaticElf | ExecutableFormat::DynamicElf { .. }
        )
    {
        bail!("refusing privileged metadata for a non-ELF store target: {target}");
    }
    let metadata = metadata.unwrap_or_default();
    let mut command = if metadata.has_privilege() {
        if let Some(capabilities) = metadata.capabilities.as_ref() {
            if capabilities.rootid != 0 {
                bail!(
                    "file capability rootid {} is not supported by the initial user namespace",
                    capabilities.rootid
                );
            }
        }
        if let ExecutableFormat::DynamicElf { interpreter } = &format {
            validate_privileged_interpreter(interpreter)?;
        }
        prepare_privileged_executable(&root, &executable, &metadata, &keep_files[0])?;
        let mut command = std::process::Command::new(&executable);
        command.arg0(target);
        command.args(args);
        command.env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        );
        let remove_keys: Vec<std::ffi::OsString> = std::env::vars_os()
            .filter_map(|(key, _)| {
                let name = key.to_str()?;
                (name.starts_with("LD_")
                    || matches!(
                        name,
                        "GCONV_PATH"
                            | "PYTHONPATH"
                            | "PYTHONHOME"
                            | "PERL5LIB"
                            | "PERL5OPT"
                            | "NLSPATH"
                            | "LOCPATH"
                            | "TZDIR"
                            | "HOSTALIASES"
                            | "RES_OPTIONS"
                            | "LOCALDOMAIN"
                            | "GETCONF_DIR"
                    ))
                .then_some(key)
            })
            .collect();
        for key in remove_keys {
            command.env_remove(key);
        }
        command
    } else {
        match plan {
            ExecutionPlan::Direct => {
                let mut command = std::process::Command::new(&executable);
                command.arg0(target);
                command.args(args);
                command
            }
            ExecutionPlan::Dynamic { loader } => {
                let mut command = std::process::Command::new(loader);
                command.arg("--argv0").arg(target);
                let mut layer_roots = vec![root.clone()];
                layer_roots.extend(dependency_roots.iter().cloned());
                let library_dirs = store_library_dirs(&layer_roots)?;
                if !library_dirs.is_empty() {
                    let joined = library_dirs
                        .iter()
                        .map(|path| path.to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join(":");
                    command.arg("--library-path").arg(joined);
                }
                command.arg(&executable).args(args);
                command
            }
        }
    };
    let _keep_files = &keep_files;
    let limits = protection::runtime_limits();
    protection::sanitize_environment(&mut command);
    crate::install_parent_signal_handlers();
    unsafe {
        command.pre_exec(move || {
            for sig in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP] {
                if libc::signal(sig, libc::SIG_DFL) == libc::SIG_ERR {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // Install seccomp while still privileged; after setresuid we
            // process lacks CAP_SYS_ADMIN and no_new_privs is not set.
            if privileged_target {
                protection::install_minimal_seccomp()?;
            }
            let real_uid = libc::getuid();
            let effective_uid = libc::geteuid();
            if effective_uid == 0 && real_uid != 0 {
                let real_gid = libc::getgid();
                const PR_CAP_AMBIENT: libc::c_int = 47;
                const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
                let _ = libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
                if libc::setgroups(1, &real_gid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setresgid(real_gid, real_gid, real_gid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setresuid(real_uid, real_uid, real_uid) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::geteuid() != real_uid
                    || libc::getuid() != real_uid
                    || libc::getegid() != real_gid
                    || libc::getgid() != real_gid
                {
                    return Err(std::io::Error::other(
                        "privilege drop verification failed",
                    ));
                }
            }
            protection::apply_child_protections(limits, privileged_target, privileged_target)?;
            crate::seccomp::close_inherited_fds()?;
            Ok(())
        });
    }

    let child = command.spawn().map_err(|error| {
        anyhow::anyhow!(
            "{}",
            crate::lsm::explain_failure(&format!("spawning {target}"), &error)
        )
    })?;
    let protections = protection::protection_labels(limits, privileged_target);
    let child_pid = child.id();
    let code = supervise_child(&root, target, child_pid, protections)?;
    drop(child);
    Ok(code)
}
