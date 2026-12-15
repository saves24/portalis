//! pwrap: a small, non-setuid, Portalis-only Linux process runtime.
//!
//! pwrap deliberately has no bubblewrap-compatible command line. It reads one
//! versioned JSON configuration from a file (normally `/dev/fd/3`), prepares a
//! private mount tree, and executes the configured target.

#[path = "../protocol.rs"]
mod protocol;

mod config;
mod mounts;
mod process;

use anyhow::{bail, Context, Result};
use config::{absolute, expand, validate_config};
use mounts::setup_rootfs;
use process::{
    drop_capabilities, environment, forward_and_wait, run_target, set_dumpable, set_pdeathsig,
    setup_namespaces, setup_user_namespace,
};
use protocol::PwrapConfig;
use std::fs;

const MAX_CONFIG: u64 = 1024 * 1024;
const CONFIG_FD: &str = "/dev/fd/3";
const OLDROOT: &str = ".pwrap-oldroot";

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("pwrap: {error:#}");
            std::process::exit(126);
        }
    }
}

fn run() -> Result<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "--version-probe" {
        println!("pwrap {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    let (config_path, target, target_args) = parse_arguments(&args)?;
    let config = read_config(&config_path)?;
    validate_config(&config, &target)?;

    if config.process.die_with_parent {
        set_pdeathsig();
    }

    if config.namespace.user {
        setup_user_namespace()?;
    }
    setup_namespaces(&config.namespace)?;
    set_dumpable(false)?;

    if config.namespace.pid {
        // Safety: fork duplicates the already-unshared process. The child
        // becomes PID 1 in the new PID namespace; the parent forwards signals.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            bail!("fork for the PID namespace failed: {}", std::io::Error::last_os_error());
        }
        if pid == 0 {
            if let Err(error) = child_main(&config, &target, &target_args) {
                eprintln!("pwrap: {error:#}");
                unsafe { libc::_exit(127) };
            }
            unreachable!("child_main always returns an error or execs");
        }
        forward_and_wait(pid)
    } else {
        child_main(&config, &target, &target_args)?;
        Ok(0)
    }
}

fn parse_arguments(args: &[String]) -> Result<(String, String, Vec<String>)> {
    let separator = args
        .iter()
        .position(|value| value == "--")
        .ok_or_else(|| anyhow::anyhow!("usage: pwrap CONFIG -- TARGET [ARG...]"))?;
    if separator != 1 {
        bail!("pwrap accepts exactly one configuration path before --");
    }
    let target = args
        .get(separator + 1)
        .ok_or_else(|| anyhow::anyhow!("pwrap requires a target after --"))?;
    Ok((
        args[0].clone(),
        target.clone(),
        args[separator + 2..].to_vec(),
    ))
}

fn read_config(path: &str) -> Result<PwrapConfig> {
    let metadata = fs::metadata(path).with_context(|| format!("reading {path}"))?;
    if metadata.len() > MAX_CONFIG {
        bail!("pwrap configuration is larger than {MAX_CONFIG} bytes");
    }
    let text = fs::read_to_string(path).with_context(|| format!("reading {path}"))?;
    if text.len() as u64 > MAX_CONFIG {
        bail!("pwrap configuration is larger than {MAX_CONFIG} bytes");
    }
    if path == CONFIG_FD {
        // The launcher passes a heredoc on fd 3. It must not survive into the
        // target process.
        unsafe {
            libc::close(3);
        }
    }
    let config: PwrapConfig =
        serde_json::from_str(&text).context("parsing the pwrap configuration")?;
    Ok(config)
}

fn child_main(config: &PwrapConfig, target: &str, target_args: &[String]) -> Result<()> {
    if config.process.die_with_parent {
        set_pdeathsig();
    }
    if config.process.new_session {
        // Safety: setsid only affects the calling process after the fork.
        if unsafe { libc::setsid() } < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EPERM) {
                return Err(error).context("creating a new session");
            }
        }
        if unsafe { libc::isatty(libc::STDIN_FILENO) } == 1 {
            // Best effort: a terminal that is still owned by the caller's
            // session cannot be acquired, but an idle one can.
            unsafe {
                libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY, 0);
            }
        }
    }
    let root = absolute(&config.root, "container root")?;
    let root_canonical = fs::canonicalize(&root)
        .with_context(|| format!("resolving container root {}", root.display()))?;
    setup_rootfs(config, &root_canonical)?;

    let environment = environment(config)?;
    drop_capabilities()?;
    set_dumpable(false)?;

    let cwd = match &config.process.chdir {
        Some(value) => Some(absolute(&expand(value)?, "chdir")?),
        None => None,
    };
    run_target(target, target_args, &environment, cwd.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::config::{absolute, expand};
    use super::mounts::{ensure_target, TargetKind};
    use super::protocol::{Namespace, Process, PROTOCOL};

    #[test]
    fn absolute_paths_reject_parent_components() {
        assert!(absolute("/portalis/containers/x", "root").is_ok());
        assert!(absolute("/portalis/../etc", "root").is_err());
        assert!(absolute("relative", "root").is_err());
    }

    #[test]
    fn expansion_only_uses_known_prefixes() {
        assert_eq!(expand("$HOME/Downloads").expect("home"), {
            format!("{}/Downloads", std::env::var("HOME").expect("HOME"))
        });
        assert_eq!(expand("/literal/$HOME").expect("literal"), "/literal/$HOME");
    }

    #[test]
    fn mount_targets_use_the_right_placeholder_type() {
        let work = tempfile::tempdir().expect("tempdir");
        let root = work.path();
        let file = root.join("dev/null");
        ensure_target(root, &file, TargetKind::File).expect("file target");
        assert!(file.is_file());
        let directory = root.join("var/lib/app");
        ensure_target(root, &directory, TargetKind::Directory).expect("directory target");
        assert!(directory.is_dir());
    }

    #[test]
    fn config_protocol_is_versioned() {
        let config = PwrapConfig {
            protocol: PROTOCOL,
            root: "/portalis/containers/x".into(),
            target: "/usr/bin/x".into(),
            env: Default::default(),
            mounts: Vec::new(),
            namespace: Namespace::default(),
            process: Process::default(),
            root_tmpfs_mb: 0,
        };
        let text = serde_json::to_string(&config).expect("serialize");
        let decoded: PwrapConfig = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(decoded.protocol, PROTOCOL);
    }
}
