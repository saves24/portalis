//! pstratum: a small, non-setuid, Portalis-only Linux launcher runtime.

#[path = "../../file_capability.rs"]
mod file_capability;
#[path = "../../lsm.rs"]
#[allow(dead_code)]
mod lsm;
#[path = "../protocol.rs"]
mod protocol;

mod config;
mod group_runtime;
mod protection;
#[path = "../isolation.rs"]
mod isolation;
mod store_manifest;
mod view;

use anyhow::{bail, Context, Result};
use config::{absolute, validate_config};
use protocol::PstratumConfig;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

const MAX_CONFIG: u64 = 1024 * 1024;
const CONFIG_FD: &str = "/dev/fd/3";

static PENDING_SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

extern "C" fn record_signal(signal: libc::c_int) {
    PENDING_SIGNAL.store(signal, std::sync::atomic::Ordering::Relaxed);
}

fn install_signal_handler(signal: libc::c_int, handler: extern "C" fn(libc::c_int)) {
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = handler as *const () as usize;
        action.sa_flags = 0;
        libc::sigemptyset(&mut action.sa_mask);
        let _ = libc::sigaction(signal, &action, std::ptr::null_mut());
    }
}

fn install_parent_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
        libc::signal(libc::SIGQUIT, libc::SIG_IGN);
    }
    install_signal_handler(libc::SIGTERM, record_signal);
    install_signal_handler(libc::SIGHUP, record_signal);
}

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("pstratum: {error:#}");
            std::process::exit(126);
        }
    }
}

fn run() -> Result<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "--version-probe" {
        println!("pstratum {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    let real_root = unsafe { libc::getuid() } == 0;
    if args
        .first()
        .is_some_and(|mode| matches!(mode.as_str(), "broker" | "join" | "control"))
    {
        if !real_root {
            bail!("pstratum internal group runtime requires real root");
        }
        return group_runtime::dispatch(&args);
    }
    if args.len() == 3 && args[0] == "--portalis-internal-lifecycle" {
        if !real_root {
            bail!("pstratum internal lifecycle mode requires real root");
        }
        match args[1].as_str() {
            "prepare" => view::ensure_shared(Path::new(&args[2]))?,
            "release" => view::release_shared(Path::new(&args[2]))?,
            other => bail!("unknown internal lifecycle action: {other}"),
        }
        return Ok(0);
    }
    let (config_path, target, target_args) = parse_arguments(&args)?;
    let config = read_config(&config_path)?;
    validate_config(&config, &target)?;
    let isolation = isolation::Isolation::create(isolation::IsolationConfig::runtime_default())?;
    let result = run_host_view(&config, &target, &target_args, &isolation);
    drop(isolation);
    result
}

fn run_host_view(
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
    view::select_and_prepare(&root)?;
    let dependency_roots = view::dependency_layer_roots(&root)?;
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
        if metadata
            .capabilities
            .as_ref()
            .is_some_and(|capabilities| capabilities.rootid != 0)
        {
            bail!(
                "file capability rootid {} is not supported by the initial user namespace",
                metadata.capabilities.as_ref().unwrap().rootid
            );
        }
        view::ensure_private_mount_namespace()?;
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
    install_parent_signal_handlers();
    unsafe {
        command.pre_exec(move || {
            for sig in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP] {
                if libc::signal(sig, libc::SIG_DFL) == libc::SIG_ERR {
                    return Err(std::io::Error::last_os_error());
                }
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
            protection::apply_child_protections(limits, privileged_target)?;
            Ok(())
        });
    }

    let child = command.spawn().map_err(|error| {
        anyhow::anyhow!(
            "{}",
            crate::lsm::explain_failure(&format!("spawning {target}"), &error)
        )
    })?;
    let child_pid = child.id();
    let starttime = protocol::proc_starttime(child_pid).unwrap_or_default();
    let uid = unsafe { libc::getuid() } as u32;
    let gid = unsafe { libc::getgid() } as u32;
    let mut record = protocol::new_run_record(
        &root,
        target,
        std::process::id(),
        child_pid,
        starttime,
        uid,
        gid,
    );
    record.protections = protection::protection_labels(limits, privileged_target);
    if let Err(error) = protocol::write_run_record(&root, &record) {
        eprintln!("pstratum: warning: cannot write initial run record: {error}");
    }

    let mut status: libc::c_int = 0;
    loop {
        let waited =
            unsafe { libc::waitpid(child_pid as i32, &mut status, libc::WUNTRACED | libc::WCONTINUED) };
        if waited == child_pid as i32 {
            if libc::WIFSTOPPED(status) {
                let signal = libc::WSTOPSIG(status);
                record.state = "stopped".into();
                record.reason = Some(format!("stopped by signal SIG{signal}"));
                record.updated_at_ms = protocol::now_ms();
                if let Err(error) = protocol::write_run_record(&root, &record) {
                    eprintln!("pstratum: warning: cannot write stopped run record: {error}");
                }
                continue;
            }
            if libc::WIFCONTINUED(status) {
                record.state = "running".into();
                record.reason = None;
                record.updated_at_ms = protocol::now_ms();
                if let Err(error) = protocol::write_run_record(&root, &record) {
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
                if let Err(error) = protocol::write_run_record(&root, &record) {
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
                if let Err(error) = protocol::write_run_record(&root, &record) {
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
            if let Err(error) = protocol::write_run_record(&root, &record) {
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
        if let Err(write_error) = protocol::write_run_record(&root, &record) {
            eprintln!("pstratum: warning: cannot write failed run record: {write_error}");
        }
        return Err(anyhow::anyhow!(
            "waiting for child process {child_pid}: {error}"
        ));
    }
}

fn prepare_privileged_executable(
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

const MAX_ELF_INSPECT_SIZE: u64 = 64 * 1024 * 1024;
const MAX_INTERPRETER_DEPTH: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExecutableFormat {
    NotElf,
    StaticElf,
    DynamicElf {
        interpreter: String,
    },
    Script {
        interpreter: String,
        argument: Option<String>,
    },
}

#[derive(Debug)]
enum ExecutionPlan {
    Direct,
    Dynamic { loader: PathBuf },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvCandidateState {
    Skip,
    PermissionDenied,
    Execute,
}

#[cfg(test)]
fn validate_execution_plan(
    root: &Path,
    executable: &Path,
) -> Result<(ExecutionPlan, Vec<fs::File>)> {
    let (plan, files, _) = validate_execution_plan_mode(root, &[], executable, false)?;
    Ok((plan, files))
}

fn validate_execution_plan_mode(
    root: &Path,
    dependency_roots: &[PathBuf],
    executable: &Path,
    trusted_path: bool,
) -> Result<(ExecutionPlan, Vec<fs::File>, ExecutableFormat)> {
    let path_env = if trusted_path {
        Some(std::ffi::OsString::from(
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        ))
    } else {
        std::env::var_os("PATH")
    };
    let mut files = Vec::new();
    let mut target_file = open_checked_executable(executable, "store executable")?;
    let format = inspect_executable_format(executable, &mut target_file, Some(root))?;
    files.push(target_file);
    match format.clone() {
        ExecutableFormat::DynamicElf { interpreter } => {
            let loader = resolve_interpreter_in_layers(
                root,
                dependency_roots,
                &interpreter,
                "dynamic ELF interpreter",
            )?;
            let mut loader_file = open_checked_executable(&loader, "store ELF loader")?;
            let loader_format = inspect_executable_format(&loader, &mut loader_file, Some(root))?;
            if matches!(
                loader_format,
                ExecutableFormat::NotElf | ExecutableFormat::Script { .. }
            ) {
                bail!("store ELF loader {} is not an ELF file", loader.display());
            }
            files.push(loader_file);
            continue_view_image(&loader, &loader_format, 1, &mut files, &path_env)?;
            Ok((ExecutionPlan::Dynamic { loader }, files, format))
        }
        ExecutableFormat::Script {
            interpreter,
            argument,
        } => {
            validate_view_script_chain(
                &interpreter,
                argument.as_deref(),
                1,
                &mut files,
                &path_env,
            )?;
            Ok((ExecutionPlan::Direct, files, format))
        }
        ExecutableFormat::StaticElf | ExecutableFormat::NotElf => {
            Ok((ExecutionPlan::Direct, files, format))
        }
    }
}

fn continue_view_image(
    path: &Path,
    format: &ExecutableFormat,
    depth: usize,
    files: &mut Vec<fs::File>,
    path_env: &Option<std::ffi::OsString>,
) -> Result<()> {
    match format {
        ExecutableFormat::DynamicElf { interpreter } => validate_view_interpreter(
            interpreter,
            &format!("{} ELF interpreter", path.display()),
            depth + 1,
            files,
            path_env,
        ),
        ExecutableFormat::Script {
            interpreter,
            argument,
        } => {
            validate_view_script_chain(interpreter, argument.as_deref(), depth + 1, files, path_env)
        }
        ExecutableFormat::StaticElf | ExecutableFormat::NotElf => Ok(()),
    }
}

fn validate_view_interpreter(
    interpreter: &str,
    role: &str,
    depth: usize,
    files: &mut Vec<fs::File>,
    path_env: &Option<std::ffi::OsString>,
) -> Result<()> {
    if depth > MAX_INTERPRETER_DEPTH {
        bail!("too many nested interpreter levels while checking {role}");
    }
    if interpreter.is_empty() {
        bail!("{role} path is empty");
    }
    if !interpreter.starts_with('/') {
        bail!("{role} is not an absolute view path: {interpreter}");
    }
    validate_view_image(Path::new(interpreter), role, depth, files, path_env)
}

fn validate_view_image(
    path: &Path,
    role: &str,
    depth: usize,
    files: &mut Vec<fs::File>,
    path_env: &Option<std::ffi::OsString>,
) -> Result<()> {
    if depth > MAX_INTERPRETER_DEPTH {
        bail!(
            "too many nested interpreter levels while checking {role} {}",
            path.display()
        );
    }
    let mut file = open_checked_view_executable(path, role)?;
    let format = inspect_executable_format(path, &mut file, None)?;
    files.push(file);
    continue_view_image(path, &format, depth, files, path_env)
}

fn validate_view_script_chain(
    interpreter: &str,
    argument: Option<&str>,
    depth: usize,
    files: &mut Vec<fs::File>,
    path_env: &Option<std::ffi::OsString>,
) -> Result<()> {
    if depth > MAX_INTERPRETER_DEPTH {
        bail!("too many nested script interpreters while checking {interpreter}");
    }
    if interpreter.is_empty() || !interpreter.starts_with('/') {
        bail!("script shebang interpreter is not an absolute view path: {interpreter}");
    }
    let interpreter_path = Path::new(interpreter);
    validate_view_image(
        interpreter_path,
        "script shebang interpreter",
        depth,
        files,
        path_env,
    )?;
    let is_env = interpreter_path.file_name().and_then(|name| name.to_str()) == Some("env");
    if is_env {
        let Some(argument) = argument else {
            bail!("script shebang uses /usr/bin/env without a program name; cannot verify interpreter");
        };
        if argument.starts_with('-') || argument.chars().any(char::is_whitespace) {
            bail!(
                "script shebang uses /usr/bin/env with options or whitespace; cannot verify interpreter: {argument}"
            );
        }
        validate_env_program(argument, depth + 1, files, path_env)?;
    }
    Ok(())
}

fn validate_env_program(
    program: &str,
    depth: usize,
    files: &mut Vec<fs::File>,
    path_env: &Option<std::ffi::OsString>,
) -> Result<()> {
    if depth > MAX_INTERPRETER_DEPTH {
        bail!("too many nested interpreter levels while checking env program {program}");
    }
    if program.is_empty() {
        bail!("env-selected interpreter name is empty");
    }
    if program.as_bytes().contains(&0) {
        bail!("env-selected interpreter contains a NUL byte");
    }
    if program.contains('/') {
        let candidate = PathBuf::from(program);
        match probe_env_candidate(&candidate)? {
            EnvCandidateState::Execute => {
                return validate_env_candidate(&candidate, depth, files, path_env);
            }
            EnvCandidateState::PermissionDenied => {
                bail!("env-selected interpreter path is not accessible: {program}");
            }
            EnvCandidateState::Skip => {
                bail!("env-selected interpreter is missing or not executable: {program}");
            }
        }
    }
    let entries = env_path_entries(path_env)?;
    let mut permission_denied = false;
    for entry in entries {
        let candidate = if entry.as_os_str().is_empty() {
            PathBuf::from(program)
        } else {
            PathBuf::from(&entry).join(program)
        };
        match probe_env_candidate(&candidate)? {
            EnvCandidateState::Skip => continue,
            EnvCandidateState::PermissionDenied => {
                permission_denied = true;
                continue;
            }
            EnvCandidateState::Execute => {
                validate_env_candidate(&candidate, depth, files, path_env)?;
                return Ok(());
            }
        }
    }
    if permission_denied {
        bail!("cannot resolve env-selected interpreter {program}: PATH contained inaccessible candidates");
    }
    bail!("cannot resolve env-selected interpreter {program} using inherited PATH");
}

fn validate_env_candidate(
    candidate: &Path,
    depth: usize,
    files: &mut Vec<fs::File>,
    path_env: &Option<std::ffi::OsString>,
) -> Result<()> {
    let mut file = open_checked_view_executable(candidate, "env-selected interpreter")?;
    let format = inspect_executable_format(candidate, &mut file, None)?;
    files.push(file);
    continue_view_image(candidate, &format, depth, files, path_env)
}

fn probe_env_candidate(candidate: &Path) -> Result<EnvCandidateState> {
    let metadata = match fs::metadata(candidate) {
        Ok(metadata) => metadata,
        Err(error) => {
            let errno = error.raw_os_error().unwrap_or(0);
            if errno == libc::ENOENT || errno == libc::ENOTDIR {
                return Ok(EnvCandidateState::Skip);
            }
            if errno == libc::EACCES || errno == libc::EPERM {
                return Ok(EnvCandidateState::PermissionDenied);
            }
            bail!(
                "cannot inspect env PATH candidate {}: {error}",
                candidate.display()
            );
        }
    };
    if !metadata.file_type().is_file() {
        return Ok(EnvCandidateState::Skip);
    }
    if !is_executable(candidate)? {
        return Ok(EnvCandidateState::Skip);
    }
    Ok(EnvCandidateState::Execute)
}

fn is_executable(path: &Path) -> Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let path_c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow::anyhow!("env PATH candidate contains a NUL byte"))?;
    let result = unsafe {
        libc::faccessat(
            libc::AT_FDCWD,
            path_c.as_ptr(),
            libc::X_OK,
            libc::AT_EACCESS,
        )
    };
    if result == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    let errno = error.raw_os_error().unwrap_or(0);
    if errno == libc::ENOENT || errno == libc::ENOTDIR {
        return Ok(false);
    }
    if errno == libc::EACCES || errno == libc::EPERM {
        return Ok(false);
    }
    bail!(
        "cannot check executable permission on {}: {error}",
        path.display()
    );
}

fn env_path_entries(path_env: &Option<std::ffi::OsString>) -> Result<Vec<std::ffi::OsString>> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let value = match path_env {
        Some(value) => value.clone(),
        None => default_env_path()?,
    };
    let mut entries = Vec::new();
    for part in value.as_bytes().split(|byte| *byte == b':') {
        entries.push(std::ffi::OsString::from_vec(part.to_vec()));
    }
    Ok(entries)
}

fn default_env_path() -> Result<std::ffi::OsString> {
    use std::os::unix::ffi::OsStringExt;
    let mut buffer = vec![0u8; 256];
    let mut needed =
        unsafe { libc::confstr(libc::_CS_PATH, buffer.as_mut_ptr().cast(), buffer.len()) };
    if needed == 0 {
        bail!("PATH is unset and the libc default PATH is unavailable");
    }
    if needed > buffer.len() {
        buffer.resize(needed, 0);
        needed = unsafe { libc::confstr(libc::_CS_PATH, buffer.as_mut_ptr().cast(), buffer.len()) };
        if needed == 0 || needed > buffer.len() {
            bail!("cannot read the libc default PATH");
        }
    }
    let length = needed.saturating_sub(1);
    Ok(std::ffi::OsString::from_vec(buffer[..length].to_vec()))
}

fn resolve_interpreter_in_layers(
    root: &Path,
    dependency_roots: &[PathBuf],
    interpreter: &str,
    role: &str,
) -> Result<PathBuf> {
    let mut last_error = None;
    for layer in std::iter::once(root).chain(dependency_roots.iter().map(PathBuf::as_path)) {
        match resolve_interpreter_candidate(layer, interpreter, role) {
            Ok(path) => return Ok(path),
            Err(error) => {
                let text = format!("{error:#}").to_ascii_lowercase();
                if text.contains("missing") || text.contains("no such file") {
                    last_error = Some(error);
                    continue;
                }
                return Err(error);
            }
        }
    }
    match last_error {
        Some(error) => Err(error),
        None => resolve_interpreter_in_root(root, interpreter, role),
    }
}

fn resolve_interpreter_in_root(root: &Path, interpreter: &str, role: &str) -> Result<PathBuf> {
    match resolve_interpreter_candidate(root, interpreter, role) {
        Ok(path) => Ok(path),
        Err(error) => {
            let text = format!("{error:#}");
            let lower = text.to_ascii_lowercase();
            let missing = lower.contains("no such file") || lower.contains("not found");
            if missing && !text.contains("escapes through a symlink") {
                if let Some(alias) = usrmerge_interpreter_alias(interpreter) {
                    if let Ok(path) = resolve_interpreter_candidate(root, &alias, role) {
                        return Ok(path);
                    }
                }
            }
            Err(error)
        }
    }
}

fn usrmerge_interpreter_alias(interpreter: &str) -> Option<String> {
    if interpreter
        .split('/')
        .any(|component| component == "." || component == "..")
    {
        return None;
    }
    for (alias, canonical) in [
        ("/bin/", "/usr/bin/"),
        ("/sbin/", "/usr/sbin/"),
        ("/lib/", "/usr/lib/"),
        ("/lib64/", "/usr/lib64/"),
    ] {
        if let Some(rest) = interpreter.strip_prefix(alias) {
            if !rest.is_empty() {
                return Some(format!("{canonical}{rest}"));
            }
        }
    }
    None
}

fn resolve_interpreter_candidate(root: &Path, interpreter: &str, role: &str) -> Result<PathBuf> {
    if interpreter.is_empty() {
        bail!("{role} path is empty");
    }
    if !interpreter.starts_with('/') {
        bail!("{role} is not an absolute store path: {interpreter}");
    }
    if interpreter.as_bytes().contains(&0) {
        bail!("{role} contains a NUL byte");
    }
    let candidate = root.join(interpreter.trim_start_matches('/'));
    let resolved = match resolve_link(root, &candidate) {
        Ok(path) => path,
        Err(error) => {
            let text = format!("{error:#}");
            let lower = text.to_ascii_lowercase();
            if text.contains("escapes through a symlink") {
                bail!("{role} escapes store root: {interpreter}: {error:#}");
            }
            if lower.contains("no such file") || lower.contains("not found") {
                bail!("{role} is missing: {interpreter}: {error:#}");
            }
            if text.contains("too many symbolic links") {
                bail!("{role} has an unresolvable symbolic-link chain: {interpreter}: {error:#}");
            }
            bail!("{role} cannot be resolved: {interpreter}: {error:#}");
        }
    };
    if !resolved.starts_with(root) {
        bail!("{role} escapes store root: {interpreter}");
    }
    let metadata = match fs::symlink_metadata(&resolved) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!("{role} is missing: {interpreter}");
        }
        Err(error) => {
            bail!("{role} cannot be inspected: {interpreter}: {error}");
        }
    };
    if !metadata.file_type().is_file() {
        bail!("{role} is not a regular file: {interpreter}");
    }
    Ok(resolved)
}

fn lexical_path(path: &Path) -> Option<std::path::PathBuf> {
    let mut normalized = std::path::PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(_) => return None,
            std::path::Component::RootDir => normalized.push("/"),
            std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => normalized.push(part),
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
        }
    }
    Some(normalized)
}

fn runpath_component_is_safe(path: &Path, component: &str, allowed_root: Option<&Path>) -> bool {
    if component.is_empty() {
        return false;
    }
    let expanded = if component == "$ORIGIN" {
        path.parent().map(|parent| parent.to_path_buf())
    } else if let Some(rest) = component.strip_prefix("$ORIGIN/") {
        path.parent().map(|parent| parent.join(rest))
    } else if component.starts_with('/') {
        Some(std::path::PathBuf::from(component))
    } else {
        return false;
    };
    let Some(expanded) = expanded else {
        return false;
    };
    let Some(normalized) = lexical_path(&expanded) else {
        return false;
    };
    match allowed_root {
        Some(root) => match lexical_path(root) {
            Some(root) => normalized.starts_with(root),
            None => false,
        },
        None => {
            if component.starts_with('$') {
                !component.split('/').any(|part| part == "..")
            } else {
                false
            }
        }
    }
}

fn inspect_executable_format(
    path: &Path,
    file: &mut fs::File,
    allowed_root: Option<&Path>,
) -> Result<ExecutableFormat> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))
        .with_context(|| format!("seeking {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("reading metadata for {}", path.display()))?;
    let mut prefix = [0u8; 4];
    let mut total = 0usize;
    while total < prefix.len() {
        match file.read(&mut prefix[total..]) {
            Ok(0) => break,
            Ok(read) => total += read,
            Err(error) => bail!("reading executable {}: {error}", path.display()),
        }
    }
    if total == 4 && &prefix == b"\x7fELF" {
        if metadata.len() > MAX_ELF_INSPECT_SIZE {
            bail!(
                "ELF file {} is larger than {} bytes and cannot be inspected safely",
                path.display(),
                MAX_ELF_INSPECT_SIZE
            );
        }
        file.seek(SeekFrom::Start(0))
            .with_context(|| format!("seeking {}", path.display()))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .with_context(|| format!("reading ELF file {}", path.display()))?;
        let elf = goblin::elf::Elf::parse(&bytes)
            .map_err(|error| anyhow::anyhow!("invalid ELF file {}: {error}", path.display()))?;
        if let Some(dynamic) = &elf.dynamic {
            for entry in &dynamic.dyns {
                if matches!(
                    entry.d_tag,
                    goblin::elf::dynamic::DT_RPATH | goblin::elf::dynamic::DT_RUNPATH
                ) {
                    let Some(value) = elf.dynstrtab.get_at(entry.d_val as usize) else {
                        continue;
                    };
                    for component in value.split(':') {
                        if !runpath_component_is_safe(path, component, allowed_root) {
                            bail!(
                                "ELF file {} has an unsafe library search path {:?}",
                                path.display(),
                                component
                            );
                        }
                    }
                }
            }
        }
        let expected_machine = match std::env::consts::ARCH {
            "x86_64" => Some(goblin::elf::header::EM_X86_64),
            "aarch64" => Some(goblin::elf::header::EM_AARCH64),
            _ => None,
        };
        if let Some(expected_machine) = expected_machine {
            if elf.header.e_machine != expected_machine {
                bail!(
                    "ELF file {} architecture {} does not match host architecture {}",
                    path.display(),
                    elf.header.e_machine,
                    std::env::consts::ARCH
                );
            }
        }
        if let Some(interpreter) = elf.interpreter {
            let interpreter = interpreter.to_string();
            if interpreter.is_empty() {
                bail!("dynamic ELF file {} has an empty PT_INTERP", path.display());
            }
            return Ok(ExecutableFormat::DynamicElf { interpreter });
        }
        return Ok(ExecutableFormat::StaticElf);
    }
    if total >= 2 && &prefix[..2] == b"#!" {
        file.seek(SeekFrom::Start(0))
            .with_context(|| format!("seeking {}", path.display()))?;
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match file.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {
                    if byte[0] == b'\n' {
                        break;
                    }
                    line.push(byte[0]);
                    if line.len() >= 512 {
                        bail!(
                            "script shebang in {} is too long to inspect",
                            path.display()
                        );
                    }
                }
                Err(error) => bail!("reading shebang from {}: {error}", path.display()),
            }
        }
        return parse_shebang(path, &line);
    }
    Ok(ExecutableFormat::NotElf)
}

fn parse_shebang(path: &Path, line: &[u8]) -> Result<ExecutableFormat> {
    if !line.starts_with(b"#!") {
        bail!("invalid shebang in {}", path.display());
    }
    let rest = &line[2..];
    let mut index = 0usize;
    while index < rest.len() && matches!(rest[index], b' ' | b'\t') {
        index += 1;
    }
    let start = index;
    while index < rest.len() && !matches!(rest[index], b' ' | b'\t') {
        index += 1;
    }
    let interpreter_bytes = &rest[start..index];
    if interpreter_bytes.is_empty() {
        bail!(
            "script {} has a shebang without an interpreter",
            path.display()
        );
    }
    let interpreter = std::str::from_utf8(interpreter_bytes)
        .map_err(|_| {
            anyhow::anyhow!(
                "script {} has a non-UTF-8 shebang interpreter",
                path.display()
            )
        })?
        .to_string();
    if !interpreter.starts_with('/') {
        bail!(
            "script {} shebang interpreter is not absolute: {interpreter}",
            path.display()
        );
    }
    while index < rest.len() && matches!(rest[index], b' ' | b'\t') {
        index += 1;
    }
    let arg_bytes = &rest[index..];
    let argument = if arg_bytes.is_empty() {
        None
    } else {
        Some(
            std::str::from_utf8(arg_bytes)
                .map_err(|_| {
                    anyhow::anyhow!("script {} has a non-UTF-8 shebang argument", path.display())
                })?
                .trim()
                .to_string(),
        )
        .filter(|value| !value.is_empty())
    };
    Ok(ExecutableFormat::Script {
        interpreter,
        argument,
    })
}

fn open_checked_executable(path: &Path, role: &str) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("reading executable metadata {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!("{role} is not a regular file: {}", path.display());
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o6000 != 0 {
        bail!(
            "refusing {role} with privileged mode {:o}: {}",
            mode,
            path.display()
        );
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening {role} {}", path.display()))?;
    let opened = file
        .metadata()
        .with_context(|| format!("reading metadata for {role} {}", path.display()))?;
    if !opened.file_type().is_file() {
        bail!("{role} is not a regular file: {}", path.display());
    }
    if opened.permissions().mode() & 0o6000 != 0 {
        bail!(
            "refusing {role} with privileged mode {:o}: {}",
            opened.permissions().mode() & 0o7777,
            path.display()
        );
    }
    file_capability::ensure_open_file_absent(&file, path, role)?;
    Ok(file)
}

fn open_checked_view_executable(path: &Path, role: &str) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening {role} {} in the runtime view", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("reading metadata for {role} {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!(
            "{role} is not a regular file in the runtime view: {}",
            path.display()
        );
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o6000 != 0 {
        bail!(
            "refusing {role} with privileged mode {:o} in the runtime view: {}",
            mode,
            path.display()
        );
    }
    file_capability::ensure_open_file_absent(&file, path, role)?;
    Ok(file)
}

#[cfg(test)]
fn reject_privileged_executable(path: &Path) -> Result<()> {
    open_checked_executable(path, "store executable").map(|_| ())
}

fn store_library_dirs(roots: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for root in roots {
        let mut local = Vec::new();
        for candidate in ["lib", "lib64", "usr/lib", "usr/lib64"] {
            collect_library_dirs(root, &root.join(candidate), 2, &mut local)?;
        }
        local.sort();
        local.dedup();
        for directory in local {
            if !dirs.contains(&directory) {
                dirs.push(directory);
            }
        }
    }
    Ok(dirs)
}

fn library_link_stays_inside(root: &Path, path: &Path) -> Result<bool> {
    let target = fs::read_link(path)?;
    let candidate = if target.is_absolute() {
        target
    } else {
        match path.parent() {
            Some(parent) => parent.join(target),
            None => return Ok(false),
        }
    };
    let mut normalized = std::path::PathBuf::new();
    for component in candidate.components() {
        match component {
            std::path::Component::RootDir => normalized.push("/"),
            std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => normalized.push(part),
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    return Ok(false);
                }
            }
            std::path::Component::Prefix(_) => return Ok(false),
        }
    }
    Ok(normalized.starts_with(root))
}

fn collect_library_dirs(
    root: &Path,
    directory: &Path,
    depth: usize,
    dirs: &mut Vec<PathBuf>,
) -> Result<()> {
    let metadata = match fs::symlink_metadata(directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() {
        if !library_link_stays_inside(root, directory)? {
            bail!(
                "store library directory symlink {} escapes its layer",
                directory.display()
            );
        }
        return Ok(());
    }
    if !metadata.is_dir() {
        return Ok(());
    }
    let entries = fs::read_dir(directory)?;
    let mut children = Vec::new();
    let mut has_library = false;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() && !library_link_stays_inside(root, &path)? {
            bail!("store library symlink {} escapes its layer", path.display());
        }
        if metadata.is_dir() {
            if depth > 0 {
                children.push(path);
            }
            continue;
        }
        if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
            if name.contains(".so") {
                has_library = true;
            }
        }
    }
    if has_library {
        dirs.push(directory.to_path_buf());
    }
    for child in children {
        collect_library_dirs(root, &child, depth - 1, dirs)?;
    }
    Ok(())
}

fn parse_arguments(args: &[String]) -> Result<(String, String, Vec<String>)> {
    let separator = args
        .iter()
        .position(|value| value == "--")
        .ok_or_else(|| anyhow::anyhow!("usage: pstratum CONFIG -- TARGET [ARG...]"))?;
    if separator != 1 {
        bail!("pstratum accepts exactly one configuration path before --");
    }
    let target = args
        .get(separator + 1)
        .ok_or_else(|| anyhow::anyhow!("pstratum requires a target after --"))?;
    Ok((
        args[0].clone(),
        target.clone(),
        args[separator + 2..].to_vec(),
    ))
}

fn read_config(path: &str) -> Result<PstratumConfig> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    if path != CONFIG_FD {
        let metadata = fs::metadata(path).with_context(|| format!("reading {path}"))?;
        if !metadata.file_type().is_file() {
            bail!("pstratum configuration is not a regular file: {path}");
        }
        if metadata.len() > MAX_CONFIG {
            bail!("pstratum configuration is larger than {MAX_CONFIG} bytes");
        }
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(if path == CONFIG_FD {
            libc::O_CLOEXEC
        } else {
            libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK
        })
        .open(path)
        .with_context(|| format!("reading {path}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {path}"))?;
    if bytes.len() as u64 > MAX_CONFIG {
        bail!("pstratum configuration is larger than {MAX_CONFIG} bytes");
    }
    let text = String::from_utf8(bytes).context("pstratum configuration is not UTF-8")?;
    let config: PstratumConfig =
        serde_json::from_str(&text).context("parsing the pstratum configuration")?;
    Ok(config)
}

fn resolve_link(root: &Path, path: &Path) -> Result<PathBuf> {
    use std::collections::VecDeque;
    use std::ffi::OsString;

    enum Part {
        Name(OsString),
        Parent,
    }

    fn parts(path: &Path) -> Result<VecDeque<Part>> {
        let mut parts = VecDeque::new();
        for component in path.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(name) => parts.push_back(Part::Name(name.to_os_string())),
                Component::ParentDir => parts.push_back(Part::Parent),
                Component::Prefix(_) => bail!("invalid symlink component in {}", path.display()),
            }
        }
        Ok(parts)
    }

    let relative = path
        .strip_prefix(root)
        .with_context(|| format!("resolving pstratum path {}", path.display()))?;
    let mut pending = parts(relative)?;
    let mut resolved: Vec<OsString> = Vec::new();
    let mut expansions = 0usize;
    while let Some(part) = pending.pop_front() {
        match part {
            Part::Parent => {
                if resolved.pop().is_none() {
                    bail!(
                        "refusing a pstratum path that escapes through a symlink: {}",
                        path.display()
                    );
                }
            }
            Part::Name(name) => {
                resolved.push(name);
                let candidate = resolved
                    .iter()
                    .fold(root.to_path_buf(), |path, part| path.join(part));
                let metadata = std::fs::symlink_metadata(&candidate)
                    .with_context(|| format!("reading pstratum path {}", candidate.display()))?;
                if !metadata.file_type().is_symlink() {
                    continue;
                }
                expansions += 1;
                if expansions > 40 {
                    bail!("too many symbolic links while resolving {}", path.display());
                }
                let link = std::fs::read_link(&candidate)
                    .with_context(|| format!("reading symlink {}", candidate.display()))?;
                if link.is_absolute() {
                    resolved.clear();
                } else {
                    resolved.pop();
                }
                let link_parts = parts(&link)?;
                for part in link_parts.into_iter().rev() {
                    pending.push_front(part);
                }
            }
        }
    }
    let resolved = resolved
        .iter()
        .fold(root.to_path_buf(), |path, part| path.join(part));
    if !resolved.starts_with(root) {
        bail!(
            "refusing a pstratum path that escapes through a symlink: {}",
            path.display()
        );
    }
    Ok(resolved)
}

#[cfg(test)]
mod capability_tests;
#[cfg(test)]
mod execution_plan_tests;
#[cfg(test)]
mod tests;
