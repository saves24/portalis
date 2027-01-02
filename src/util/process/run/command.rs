//! Building the child command with its environment and workspace directories.

use anyhow::Result;
use std::path::Path;
use std::process::{Command, Stdio};

use super::program::BUILD_PATH;
use crate::util::process::sandbox::prepare_workspace_dir;
use crate::util::process::{jobs, trusted_program};

/// The command, environment and output log shared by the sandbox runner.
pub(super) struct CommandSpec<'a> {
    pub(super) program: &'a str,
    pub(super) args: &'a [String],
    pub(super) cwd: &'a Path,
    pub(super) log: &'a mut std::fs::File,
    pub(super) extra_env: &'a [(&'a str, String)],
    pub(super) credentials: Option<(u32, u32)>,
    pub(super) landlocked: bool,
}

/// Builds the command with its environment and the landlock tmpdir.
pub(super) fn prepare_command(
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
        let home = spec.cwd.join(".home");
        prepare_workspace_dir(&home, spec.credentials)?;
        let tmp = spec.cwd.join(".tmp");
        prepare_workspace_dir(&tmp, spec.credentials)?;
        cmd.env("HOME", &home);
        cmd.env("TMPDIR", &tmp).env("TMP", &tmp).env("TEMP", &tmp);
    }
    Ok(cmd)
}
