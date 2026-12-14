//! Running a command with output capture, deadlines and process-group cleanup.
use anyhow::{bail, Context, Result};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use super::jobs;
use super::sandbox::{
    landlock_ruleset, prepare_workspace_dir, sandbox_arguments, sandbox_can_drop_uid,
    sandbox_child_setup, socket_filter,
};
use super::trusted_program;
use crate::util::limits::build_timeout_seconds;
use crate::util::sandbox::{
    build_confinement, network_left_open, sandbox_enabled, SandboxPolicy, BUILD_ROOT,
};

/// The search path a build step gets.
pub(crate) const BUILD_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The command, environment and output log shared by the sandbox runner.
struct CommandSpec<'a> {
    program: &'a str,
    args: &'a [String],
    cwd: &'a Path,
    log: &'a mut std::fs::File,
    extra_env: &'a [(&'a str, String)],
    credentials: Option<(u32, u32)>,
    landlocked: bool,
}

/// Runs a program without the build sandbox.
pub fn run_unprivileged(
    program: &str,
    args: &[String],
    cwd: &Path,
    log: &mut std::fs::File,
    extra_env: &[(&str, String)],
    credentials: Option<(u32, u32)>,
    writable: &[&Path],
) -> Result<()> {
    run_logged_with(
        CommandSpec {
            program,
            args,
            cwd,
            log,
            extra_env,
            credentials,
            landlocked: false,
        },
        None,
        false,
        Some(writable),
    )
}

/// Runs a build step, optionally as an unprivileged user.
pub fn run_logged_as(
    program: &str,
    args: &[String],
    cwd: &Path,
    log: &mut std::fs::File,
    extra_env: &[(&str, String)],
    credentials: Option<(u32, u32)>,
    policy: Option<&SandboxPolicy>,
) -> Result<()> {
    run_logged_with(
        CommandSpec {
            program,
            args,
            cwd,
            log,
            extra_env,
            credentials,
            landlocked: false,
        },
        policy,
        true,
        None,
    )
}

fn run_logged_with(
    mut spec: CommandSpec<'_>,
    policy: Option<&SandboxPolicy>,
    sandbox_required: bool,
    confine_writes: Option<&[&Path]>,
) -> Result<()> {
    let program = resolve_program(spec.program)?;
    let mut sandbox: Vec<String> = Vec::new();
    let network_allowed = policy.map(|p| p.network).unwrap_or(false);
    let sandboxed = sandbox_required && sandbox_enabled();
    let effective_uid = if sandboxed {
        spec.credentials
            .filter(|(uid, gid)| sandbox_can_drop_uid(*uid, *gid))
    } else {
        spec.credentials
    };
    if policy.is_some() && network_left_open(network_allowed, build_confinement()) {
        bail!(
            "this step must not reach the network, and {} cannot confine sockets",
            build_confinement()
        );
    }
    let landlock = landlock_ruleset(
        sandbox_required,
        policy,
        confine_writes,
        &program,
        spec.cwd,
        spec.log,
    )?;
    if landlock.is_some() {
        writeln!(
            spec.log,
            "sandbox  {}: writes limited to the workspace (no bubblewrap)",
            crate::landlock::describe()?
        )?;
        writeln!(spec.log, "reads    limited (landlock)")?;
        spec.landlocked = true;
    }
    if sandboxed {
        sandbox = sandbox_arguments(policy, spec.cwd, effective_uid, spec.log)?;
    }
    let workspace = policy
        .and_then(|policy| policy.workspace.as_deref())
        .filter(|_| !sandbox.is_empty())
        .map(|workspace| workspace.to_string_lossy().into_owned());
    let virtualize = |text: &str| match workspace.as_deref() {
        Some(workspace) => rewrite_workspace(text, workspace),
        None => text.to_string(),
    };
    let args: Vec<String> = spec.args.iter().map(|arg| virtualize(arg)).collect();
    let extra_env: Vec<(&str, String)> = spec
        .extra_env
        .iter()
        .map(|(key, value)| (*key, virtualize(value)))
        .collect();
    let logged_args: Vec<String> = redact_args(&args);
    writeln!(
        spec.log,
        "\n$ {}{} {}",
        if sandbox.is_empty() { "" } else { "[sandbox] " },
        program,
        logged_args.join(" ")
    )?;
    let mut cmd = prepare_command(&mut spec, &sandbox, &args, &extra_env, &program)?;
    if sandboxed && spec.credentials.is_some() && effective_uid.is_none() {
        let (uid, _) = spec.credentials.unwrap_or((0, 0));
        bail!("refusing to run a build as namespace root: bwrap cannot start as uid {uid}");
    }
    let landlock_fd = landlock.as_ref().map(|ruleset| ruleset.raw_fd());
    let socket_filter = if landlock.is_some() && !network_allowed {
        Some(socket_filter()?)
    } else {
        None
    };
    {
        use std::os::unix::process::CommandExt;
        // Safety: the closure only calls async-signal-safe libc functions; the
        // socket filter was built before the fork.
        unsafe {
            cmd.pre_exec(sandbox_child_setup(
                effective_uid,
                landlock_fd,
                socket_filter,
            ));
        }
    }
    crate::util::require_single_threaded()?;
    crate::util::limits::ensure_free_space(spec.cwd)?;
    let child = cmd.spawn().with_context(|| format!("running {program}"))?;
    wait_for_child(child, &program, &args, spec.cwd, spec.log)
}

/// Keeps credentials out of the build log. Names are matched after removing
/// leading dashes; values are never logged for a sensitive name. A sensitive
/// flag whose value is a separate argument hides that argument too.
fn redact_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for arg in args {
        if redact_next {
            out.push("<redacted>".to_string());
            redact_next = false;
            continue;
        }
        if is_secret_flag(arg) {
            out.push(arg.clone());
            redact_next = true;
            continue;
        }
        out.push(redact_arg(arg));
    }
    out
}

fn is_secret_flag(arg: &str) -> bool {
    if !arg.starts_with('-') || arg.contains('=') {
        return false;
    }
    secret_name(arg.trim_start_matches('-'))
}

fn redact_arg(arg: &str) -> String {
    let Some((name, _)) = arg.split_once('=') else {
        return redact_url(arg);
    };
    if secret_name(name.trim_start_matches('-')) {
        format!("{name}=<redacted>")
    } else {
        redact_url(arg)
    }
}

fn secret_name(name: &str) -> bool {
    const SECRET_NAMES: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "authorization",
        "credential",
        "cookie",
    ];
    let normalized = name.to_ascii_lowercase().replace('-', "_");
    SECRET_NAMES
        .iter()
        .any(|needle| normalized.contains(needle))
}

fn redact_url(arg: &str) -> String {
    let Some((scheme, rest)) = arg.split_once("://") else {
        return arg.to_string();
    };
    let Some((authority, tail)) = rest.split_once('@') else {
        return arg.to_string();
    };
    if !authority.contains(':') {
        return arg.to_string();
    }
    format!("{scheme}://<redacted>@{tail}")
}

#[cfg(test)]
mod redaction_tests {
    use super::{redact_arg, redact_args};

    #[test]
    fn credential_arguments_are_redacted() {
        assert_eq!(redact_arg("--token=abc"), "--token=<redacted>");
        assert_eq!(redact_arg("--api-key=abc"), "--api-key=<redacted>");
        assert_eq!(redact_arg("--prefix=/usr"), "--prefix=/usr");
        assert_eq!(
            redact_args(&["--password".into(), "hunter2".into(), "--quiet".into()]),
            vec!["--password", "<redacted>", "--quiet"]
        );
        assert_eq!(
            redact_arg("https://user:pass@example.test/file"),
            "https://<redacted>@example.test/file"
        );
    }
}

/// Resolves a bare program name against the search path the child receives.
fn resolve_program(program: &str) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    let allow_untrusted = crate::util::root_env_flag("PORTALIS_ALLOW_UNTRUSTED_BUILD_TOOLS");
    fn trusted_directory_chain(path: &Path) -> Result<()> {
        let mut current = path.parent();
        while let Some(directory) = current {
            if directory == Path::new("/") {
                break;
            }
            let meta = std::fs::metadata(directory)
                .with_context(|| format!("reading the directory {}", directory.display()))?;
            if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                bail!(
                    "refusing to run a build helper from {}: {} is writable by another account",
                    path.display(),
                    directory.display()
                );
            }
            current = directory.parent();
        }
        Ok(())
    }
    if program.contains('/') {
        return Ok(program.to_string());
    }
    for directory in BUILD_PATH.split(':') {
        let candidate = Path::new(directory).join(program);
        let Ok(meta) = std::fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if !allow_untrusted && (meta.uid() != 0 || meta.mode() & 0o022 != 0) {
            bail!(
                "refusing to run {program} from {}: it is not a root-owned, non-writable file",
                candidate.display()
            );
        }
        if !allow_untrusted {
            trusted_directory_chain(&candidate)?;
        }
        return Ok(candidate.to_string_lossy().into_owned());
    }
    // Let the spawn report a missing tool with its own error.
    Ok(program.to_string())
}

/// Builds the command with its environment and the landlock tmpdir.
fn prepare_command(
    spec: &mut CommandSpec<'_>,
    sandbox: &[String],
    args: &[String],
    extra_env: &[(&str, String)],
    program: &str,
) -> Result<Command> {
    let mut cmd = if sandbox.is_empty() {
        Command::new(program)
    } else {
        let bwrap = trusted_program("bwrap")
            .ok_or_else(|| anyhow::anyhow!("bubblewrap is not available in a system path"))?;
        let mut command = Command::new(bwrap);
        command.args(sandbox);
        command.arg(program);
        command
    };
    cmd.args(args)
        .current_dir(spec.cwd)
        .env_clear()
        .env("PATH", BUILD_PATH)
        .env("HOME", spec.cwd)
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .env("MAKEFLAGS", format!("-j{}", jobs()))
        .stdin(Stdio::null())
        .stdout(Stdio::from(spec.log.try_clone()?))
        .stderr(Stdio::from(spec.log.try_clone()?));
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if sandbox.is_empty() && spec.landlocked {
        let tmp = spec.cwd.join(".tmp");
        prepare_workspace_dir(&tmp, spec.credentials)?;
        cmd.env("TMPDIR", &tmp).env("TMP", &tmp).env("TEMP", &tmp);
    }
    Ok(cmd)
}

/// Waits for a step, stopping its process group on failure or timeout.
fn wait_for_child(
    mut child: std::process::Child,
    program: &str,
    args: &[String],
    cwd: &Path,
    log: &mut std::fs::File,
) -> Result<()> {
    let timeout = build_timeout_seconds();
    let started = std::time::Instant::now();
    loop {
        if let Err(error) = crate::util::limits::ensure_free_space(cwd) {
            let _ = stop_tree(&mut child);
            writeln!(log, "{error}")?;
            return Err(error);
        }
        if matches!(child_state(&child), ChildState::Exited | ChildState::Gone) {
            // Stop the group before reaping the leader; its pid must not be
            // reused by another process.
            let status = stop_tree(&mut child)?;
            if !status.success() {
                bail!(
                    "command failed ({}): {} {}",
                    status,
                    program,
                    args.join(" ")
                );
            }
            return Ok(());
        }
        if started.elapsed().as_secs() > timeout {
            let _ = stop_tree(&mut child);
            writeln!(
                log,
                "timed out after {timeout}s: {program} {}",
                args.join(" ")
            )?;
            bail!(
                "command timed out after {timeout}s: {} {}",
                program,
                args.join(" ")
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Reads a pipe to the end on its own thread.
fn drain_in_background<R>(pipe: Option<R>) -> std::thread::JoinHandle<Vec<u8>>
where
    R: std::io::Read + Send + 'static,
{
    const LIMIT: usize = 1024 * 1024;
    std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let mut truncated = false;
        if let Some(mut pipe) = pipe {
            let mut chunk = [0u8; 8192];
            loop {
                match std::io::Read::read(&mut pipe, &mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        if buffer.len() < LIMIT {
                            let room = LIMIT - buffer.len();
                            buffer.extend_from_slice(&chunk[..read.min(room)]);
                        }
                        if read > 0 && buffer.len() >= LIMIT {
                            truncated = true;
                        }
                    }
                }
            }
        }
        if truncated {
            buffer.extend_from_slice(b"\n[output truncated]\n");
        }
        buffer
    })
}

/// State of a direct child, read without reaping it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ChildState {
    Running,
    Exited,
    Gone,
}

fn child_state(child: &std::process::Child) -> ChildState {
    let stat = match std::fs::read_to_string(format!("/proc/{}/stat", child.id())) {
        Ok(stat) => stat,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return ChildState::Gone,
        Err(_) => return ChildState::Running,
    };
    let Some(after) = stat.rfind(") ").map(|end| &stat[end + 2..]) else {
        return ChildState::Running;
    };
    match after.chars().next() {
        Some('Z') | Some('X') => ChildState::Exited,
        _ => ChildState::Running,
    }
}

/// Stops the child's process group and then reaps the leader.
///
/// The leader remains un-reaped until the final group signal.
fn stop_tree(child: &mut std::process::Child) -> Result<std::process::ExitStatus> {
    let pid = child.id() as i32;
    match child_state(child) {
        ChildState::Gone => {
            return child
                .wait()
                .context("the child was already reaped before cleanup");
        }
        ChildState::Exited => {}
        ChildState::Running => {
            // Safety: the group id is the child's pid, set up before exec.
            unsafe {
                libc::kill(-pid, libc::SIGTERM);
            }
            let grace = std::time::Instant::now();
            while grace.elapsed().as_secs() < 10 {
                match child_state(child) {
                    ChildState::Exited => break,
                    ChildState::Running => {}
                    ChildState::Gone => {
                        return child
                            .wait()
                            .context("the child was already reaped before cleanup");
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
    // The leader is a zombie here. Killing the group before reaping it makes
    // pid reuse impossible; if the group is already empty this is ESRCH.
    // Safety: the group id is the child's pid, set up before exec.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    // The leader may not have joined its process group yet.
    let _ = child.kill();
    child.wait().context("reaping a stopped child")
}

/// Runs a program as an unprivileged user and captures its output, for steps
/// whose result has to be inspected before the next one runs.
pub fn capture_unprivileged(
    program: &str,
    args: &[String],
    cwd: &Path,
    credentials: Option<(u32, u32)>,
) -> Result<std::process::Output> {
    let program = resolve_program(program)?;
    let mut cmd = Command::new(&program);
    cmd.args(args)
        .current_dir(cwd)
        .env_clear()
        .env("PATH", BUILD_PATH)
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if credentials.is_some() {
        cmd.env("HOME", cwd);
    }
    let temporary = cwd.join(".tmp");
    prepare_workspace_dir(&temporary, credentials)?;
    cmd.env("TMPDIR", &temporary)
        .env("TMP", &temporary)
        .env("TEMP", &temporary);
    let mut confinement_log = tempfile::tempfile().context("creating the confinement log")?;
    let landlock = landlock_ruleset(
        false,
        None,
        Some(&[cwd]),
        &program,
        cwd,
        &mut confinement_log,
    )?;
    let landlock_fd = landlock.as_ref().map(crate::landlock::Ruleset::raw_fd);
    let socket_filter = if landlock.is_some() {
        Some(socket_filter()?)
    } else {
        None
    };
    use std::os::unix::process::CommandExt;
    // Safety: the closure only calls async-signal-safe libc functions; the socket
    // filter was built before the fork.
    unsafe {
        cmd.pre_exec(sandbox_child_setup(credentials, landlock_fd, socket_filter));
    }
    crate::util::require_single_threaded()?;
    let mut child = cmd
        .spawn()
        .map_err(|error| anyhow::anyhow!("running {program}: {error}"))?;
    // The pipes are drained while the child runs.
    let out_reader = drain_in_background(child.stdout.take());
    let err_reader = drain_in_background(child.stderr.take());
    let timeout = build_timeout_seconds();
    let started = std::time::Instant::now();
    let status = loop {
        if matches!(child_state(&child), ChildState::Exited | ChildState::Gone) {
            break stop_tree(&mut child)?;
        }
        if started.elapsed().as_secs() > timeout {
            let _ = stop_tree(&mut child);
            bail!("{program} did not finish within {timeout}s");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    Ok(std::process::Output {
        status,
        stdout: out_reader.join().unwrap_or_default(),
        stderr: err_reader.join().unwrap_or_default(),
    })
}

fn is_path_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'~' | b'+')
}

fn at_left_boundary(bytes: &[u8], start: usize) -> bool {
    if start == 0 {
        return true;
    }
    let previous = bytes[start - 1];
    if previous == b'/' || !is_path_byte(previous) {
        return true;
    }
    // A short option can be glued to an absolute path: -I/tmp/workspace.
    start >= 2 && bytes[start - 2] == b'-'
}

fn at_right_boundary(bytes: &[u8], end: usize) -> bool {
    match bytes.get(end) {
        None => true,
        Some(byte) => *byte == b'/' || !is_path_byte(*byte),
    }
}

fn rewrite_workspace(text: &str, workspace: &str) -> String {
    let workspace = workspace.trim_end_matches('/');
    if workspace.is_empty() || workspace == "/" {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let mut rewritten = String::with_capacity(text.len());
    let mut cursor = 0;
    while let Some(offset) = text[cursor..].find(workspace) {
        let start = cursor + offset;
        let end = start + workspace.len();
        rewritten.push_str(&text[cursor..end]);
        if at_left_boundary(bytes, start) && at_right_boundary(bytes, end) {
            rewritten.truncate(rewritten.len() - workspace.len());
            rewritten.push_str(BUILD_ROOT);
        }
        cursor = end;
    }
    rewritten.push_str(&text[cursor..]);
    rewritten
}

#[cfg(test)]
mod tests {
    use super::rewrite_workspace;

    #[test]
    fn a_workspace_path_is_rewritten_on_component_boundaries() {
        assert_eq!(rewrite_workspace("/x/work", "/x/work"), "/build");
        assert_eq!(
            rewrite_workspace("/x/work/include/lib.h", "/x/work"),
            "/build/include/lib.h"
        );
        assert_eq!(
            rewrite_workspace("--prefix=/x/work", "/x/work"),
            "--prefix=/build"
        );
        assert_eq!(
            rewrite_workspace("-I/x/work/include", "/x/work"),
            "-I/build/include"
        );
        assert_eq!(
            rewrite_workspace("PATH=/x/work/bin:/usr/bin", "/x/work"),
            "PATH=/build/bin:/usr/bin"
        );
    }

    #[test]
    fn a_workspace_name_that_only_shares_a_prefix_is_not_rewritten() {
        assert_eq!(
            rewrite_workspace("/x/work2/file", "/x/work"),
            "/x/work2/file"
        );
        assert_eq!(
            rewrite_workspace("/x/work-extra/file", "/x/work"),
            "/x/work-extra/file"
        );
        assert_eq!(
            rewrite_workspace("prefix/x/work/file", "/x/work"),
            "prefix/x/work/file"
        );
    }
}
