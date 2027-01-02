//! Running a logged build step and capturing the output of a test step.

use anyhow::{bail, Context, Result};
use std::io::Write;
use std::path::Path;


use super::command::{prepare_command, CommandSpec};
use super::program::resolve_program;

use super::redact::redact_args;
use super::rewrite::rewrite_workspace;
use super::supervision::wait_for_child;

use crate::util::process::sandbox::{
    landlock_ruleset, sandbox_arguments, sandbox_can_drop_uid, sandbox_child_setup, socket_filter,
};
use crate::util::sandbox::{build_confinement, network_left_open, sandbox_enabled, SandboxPolicy};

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
    let result = run_logged_with(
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
    );
    if result.is_ok() {
        crate::progress::advance_step();
    }
    result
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
        writeln!(
            spec.log,
            "sandbox  fallback bubblewrap: landlock is unavailable on this host (program {program}, cwd {})",
            spec.cwd.display()
        )?;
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


