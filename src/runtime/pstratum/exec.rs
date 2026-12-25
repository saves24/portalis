//! Execution plan validation and interpreter resolution.

use super::cli::resolve_link;
use super::inspect::{
    inspect_executable_format, open_checked_executable, open_checked_view_executable,
};
use anyhow::{bail, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) const MAX_ELF_INSPECT_SIZE: u64 = 64 * 1024 * 1024;
pub(crate) const MAX_INTERPRETER_DEPTH: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ExecutableFormat {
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
pub(crate) enum ExecutionPlan {
    Direct,
    Dynamic { loader: PathBuf },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnvCandidateState {
    Skip,
    PermissionDenied,
    Execute,
}

pub(crate) fn validate_execution_plan_mode(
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

pub(crate) fn continue_view_image(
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

pub(crate) fn validate_view_interpreter(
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

pub(crate) fn validate_view_image(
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

pub(crate) fn validate_view_script_chain(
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

pub(crate) fn validate_env_program(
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

pub(crate) fn validate_env_candidate(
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

pub(crate) fn probe_env_candidate(candidate: &Path) -> Result<EnvCandidateState> {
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

pub(crate) fn is_executable(path: &Path) -> Result<bool> {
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

pub(crate) fn env_path_entries(
    path_env: &Option<std::ffi::OsString>,
) -> Result<Vec<std::ffi::OsString>> {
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

pub(crate) fn default_env_path() -> Result<std::ffi::OsString> {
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

pub(crate) fn resolve_interpreter_in_layers(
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

pub(crate) fn resolve_interpreter_in_root(
    root: &Path,
    interpreter: &str,
    role: &str,
) -> Result<PathBuf> {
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

pub(crate) fn usrmerge_interpreter_alias(interpreter: &str) -> Option<String> {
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

pub(crate) fn resolve_interpreter_candidate(
    root: &Path,
    interpreter: &str,
    role: &str,
) -> Result<PathBuf> {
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

pub(crate) fn lexical_path(path: &Path) -> Option<std::path::PathBuf> {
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

pub(crate) fn runpath_component_is_safe(
    path: &Path,
    component: &str,
    allowed_root: Option<&Path>,
) -> bool {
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
