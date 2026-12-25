//! Host view launch and privileged executable preparation.

use crate::cli::resolve_link;
use crate::config::absolute;
use crate::exec::{validate_execution_plan_mode, ExecutableFormat, ExecutionPlan};
use crate::inspect::store_library_dirs;
use crate::isolation;
use crate::protection;
use crate::protocol;
use crate::record::{self, PstratumConfig};
use crate::store_manifest;
use crate::PENDING_SIGNAL;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

pub(crate) fn run_host_view(
    config: &PstratumConfig,
    target: &str,
    args: &[String],
    _isolation: &isolation::Isolation,
) -> Result<i32> {
    use std::os::unix::process::CommandExt;
    let root = absolute(&config.root, "store root")?;
    let root = fs::canonicalize(&root)
        .with_context(|| format!("resolving store root {}", root.display()))?;
    let relative = target
        .strip_prefix('/')
        .with_context(|| format!("store target is not absolute: {target}"))?;
    let candidate = root.join(relative);
    let executable = resolve_link(&root, &candidate)?;
    if !executable.starts_with(&root) {
        bail!("store target escapes its root: {target}");
    }
    if !executable.is_file() {
        bail!(
            "store target is not a regular file: {}",
            executable.display()
        );
    }
    let relative = format!(
        "/{}",
        executable
            .strip_prefix(&root)
            .with_context(|| "locating executable within store root")?
            .to_string_lossy()
    );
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
            // would lack CAP_SYS_ADMIN and no_new_privs is not set.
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
            }
            protection::apply_child_protections(limits, privileged_target, privileged_target)?;
            Ok(())
        });
    }

    let child = command.spawn().map_err(|error| {
        anyhow::anyhow!(
            "{}",
            super::lsm::explain_failure(&format!("spawning {target}"), &error)
        )
    })?;
    let child_pid = child.id();
    let starttime = protocol::proc_starttime(child_pid).unwrap_or_default();
    let uid = unsafe { libc::getuid() } as u32;
    let gid = unsafe { libc::getgid() } as u32;
    let mut record = record::new_run_record(
        &root,
        target,
        std::process::id(),
        child_pid,
        starttime,
        uid,
        gid,
    );
    record.protections = protection::protection_labels(limits, privileged_target);
    if let Err(error) = record::write_run_record(&root, &record) {
        eprintln!("pstratum: warning: cannot write initial run record: {error}");
    }

    let mut status: libc::c_int = 0;
    loop {
        let waited = unsafe {
            libc::waitpid(
                child_pid as i32,
                &mut status,
                libc::WUNTRACED | libc::WCONTINUED,
            )
        };
        if waited == child_pid as i32 {
            if libc::WIFSTOPPED(status) {
                let signal = libc::WSTOPSIG(status);
                record.state = "stopped".into();
                record.reason = Some(format!("stopped by signal SIG{signal}"));
                record.updated_at_ms = protocol::now_ms();
                if let Err(error) = record::write_run_record(&root, &record) {
                    eprintln!("pstratum: warning: cannot write stopped run record: {error}");
                }
                continue;
            }
            if libc::WIFCONTINUED(status) {
                record.state = "running".into();
                record.reason = None;
                record.updated_at_ms = protocol::now_ms();
                if let Err(error) = record::write_run_record(&root, &record) {
                    eprintln!("pstratum: warning: cannot write running run record: {error}");
                }
                continue;
            }
            if libc::WIFEXITED(status) {
                let code = libc::WEXITSTATUS(status);
                if code == 0 {
                    record.state = "exited".into();
                    record.exit_code = Some(0);
                    record.signal = None;
                    record.reason = None;
                } else {
                    record.state = "failed".into();
                    record.exit_code = Some(code);
                    record.signal = None;
                    record.reason = Some(format!("exit code {code}"));
                }
                record.updated_at_ms = protocol::now_ms();
                if let Err(error) = record::write_run_record(&root, &record) {
                    eprintln!("pstratum: warning: cannot write exited run record: {error}");
                }
                return Ok(code);
            }
            if libc::WIFSIGNALED(status) {
                let signal = libc::WTERMSIG(status);
                record.state = "failed".into();
                record.exit_code = None;
                record.signal = Some(signal);
                record.reason = Some(format!("killed by signal {signal}"));
                record.updated_at_ms = protocol::now_ms();
                if let Err(error) = record::write_run_record(&root, &record) {
                    eprintln!("pstratum: warning: cannot write failed run record: {error}");
                }
                unsafe {
                    libc::signal(signal, libc::SIG_DFL);
                    libc::raise(signal);
                }
                return Ok(128 + signal);
            }
            record.state = "failed".into();
            record.reason = Some(format!("unexpected wait status {status}"));
            record.updated_at_ms = protocol::now_ms();
            if let Err(error) = record::write_run_record(&root, &record) {
                eprintln!("pstratum: warning: cannot write failed run record: {error}");
            }
            return Ok(1);
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EINTR) {
            let pending = PENDING_SIGNAL.swap(0, std::sync::atomic::Ordering::Relaxed);
            if pending != 0 && unsafe { libc::kill(child_pid as i32, 0) } == 0 {
                unsafe { libc::kill(child_pid as i32, pending) };
            }
            continue;
        }
        record.state = "failed".into();
        record.reason = Some(format!("waitpid failed: {error}"));
        record.updated_at_ms = protocol::now_ms();
        if let Err(write_error) = record::write_run_record(&root, &record) {
            eprintln!("pstratum: warning: cannot write failed run record: {write_error}");
        }
        return Err(anyhow::anyhow!(
            "waiting for child process {child_pid}: {error}"
        ));
    }
}

pub(super) fn validate_privileged_interpreter(interpreter: &str) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;
    let path = Path::new(interpreter);
    if !path.is_absolute() {
        bail!(
            "refusing privileged target with non-system ELF interpreter: {}",
            interpreter
        );
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        bail!(
            "refusing privileged target with non-system ELF interpreter: {}",
            interpreter
        );
    }
    let text = path.to_string_lossy();
    if !(text.starts_with("/lib/")
        || text.starts_with("/lib64/")
        || text.starts_with("/usr/lib/")
        || text.starts_with("/usr/lib64/"))
    {
        bail!(
            "refusing privileged target with non-system ELF interpreter: {}",
            interpreter
        );
    }
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("host ELF interpreter is missing: {interpreter}"))?;
    let canonical_text = canonical.to_string_lossy();
    if !(canonical_text.starts_with("/lib/")
        || canonical_text.starts_with("/lib64/")
        || canonical_text.starts_with("/usr/lib/")
        || canonical_text.starts_with("/usr/lib64/"))
    {
        bail!(
            "refusing privileged target with non-system ELF interpreter: {}",
            interpreter
        );
    }
    let metadata = fs::metadata(&canonical)
        .with_context(|| format!("host ELF interpreter is missing: {interpreter}"))?;
    if !metadata.is_file() {
        bail!(
            "refusing privileged target with non-system ELF interpreter: {}",
            interpreter
        );
    }
    if metadata.uid() != 0 {
        bail!(
            "refusing privileged target with non-system ELF interpreter: {}",
            interpreter
        );
    }
    if metadata.mode() & 0o022 != 0 {
        bail!(
            "refusing privileged target with world-writable ELF interpreter: {}",
            interpreter
        );
    }
    Ok(())
}

pub(crate) fn prepare_privileged_executable(
    root: &Path,
    executable: &Path,
    metadata: &store_manifest::ExecutionMetadata,
    source: &fs::File,
) -> Result<()> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::FileExt;
    use std::os::unix::fs::OpenOptionsExt;

    if metadata.uid == u32::MAX || metadata.gid == u32::MAX {
        bail!("refusing invalid declared execution identity");
    }
    if metadata.mode & 0o7777 == 0 {
        bail!("refusing empty declared execution mode");
    }
    let parent = root
        .parent()
        .ok_or_else(|| anyhow::anyhow!("store root has no parent directory"))?;
    let work = tempfile::Builder::new()
        .prefix(".pstratum-exec-")
        .tempdir_in(parent)
        .with_context(|| {
            format!(
                "creating privileged execution directory in {}",
                parent.display()
            )
        })?;
    let temporary = work.path().join("target");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&temporary)
        .with_context(|| format!("creating privileged execution copy {}", temporary.display()))?;
    let size = source
        .metadata()
        .with_context(|| format!("inspecting {}", executable.display()))?
        .len();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut offset = 0u64;
    while offset < size {
        let want = ((size - offset) as usize).min(buffer.len());
        let read = source
            .read_at(&mut buffer[..want], offset)
            .with_context(|| format!("reading {}", executable.display()))?;
        if read == 0 {
            bail!(
                "store executable changed while copying {}",
                executable.display()
            );
        }
        std::io::Write::write_all(&mut file, &buffer[..read])?;
        offset += read as u64;
    }
    let fd = file.as_raw_fd();
    if unsafe { libc::fchown(fd, metadata.uid, metadata.gid) } != 0 {
        bail!(
            "cannot apply declared ownership to privileged execution copy: {}",
            std::io::Error::last_os_error()
        );
    }
    if unsafe { libc::fchmod(fd, metadata.mode as libc::mode_t) } != 0 {
        bail!(
            "cannot apply declared mode to privileged execution copy: {}",
            std::io::Error::last_os_error()
        );
    }
    if let Some(raw) = &metadata.capability_raw {
        let name = CString::new("security.capability").expect("static xattr name");
        if unsafe { libc::fsetxattr(fd, name.as_ptr(), raw.as_ptr().cast(), raw.len(), 0) } != 0 {
            bail!(
                "cannot apply declared file capabilities to privileged execution copy: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    enter_private_mount_namespace()?;
    let source_path = CString::new(temporary.as_os_str().as_bytes())?;
    let target_path = CString::new(executable.as_os_str().as_bytes())?;
    if unsafe {
        libc::mount(
            source_path.as_ptr(),
            target_path.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    } != 0
    {
        bail!(
            "cannot bind privileged execution copy over {}: {}",
            executable.display(),
            std::io::Error::last_os_error()
        );
    }
    drop(file);
    drop(work);
    Ok(())
}

fn enter_private_mount_namespace() -> Result<()> {
    use std::ffi::CString;
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        bail!(
            "cannot create private mount namespace: {}",
            std::io::Error::last_os_error()
        );
    }
    let root = CString::new("/").expect("static root path");
    if unsafe {
        libc::mount(
            root.as_ptr(),
            root.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        bail!(
            "cannot make mounts private: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}
