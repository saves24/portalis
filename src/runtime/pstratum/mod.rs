//! pstratum: a small, setuid-root, Portalis-only Linux launcher runtime.

#[path = "../../file_capability_core.rs"]
mod file_capability;
#[path = "../../file_capability_exec.rs"]
mod file_capability_exec;
#[allow(dead_code)]
#[path = "../isolation.rs"]
mod isolation;
#[allow(dead_code)]
#[path = "../../landlock.rs"]
mod landlock;
#[path = "../../lsm.rs"]
mod lsm;
#[path = "../protocol.rs"]
mod protocol;
#[path = "../seccomp.rs"]
mod seccomp;
#[path = "../../usrmerge_core.rs"]
mod usrmerge;

mod util {
    pub(crate) mod process {
        pub(crate) mod sandbox {
            include!("../../util/process/sandbox/network.rs");
        }
    }
}

mod cli;
mod config;
mod exec;
mod inspect;
mod protection;
mod record;
mod run;
mod store_manifest;

use anyhow::{bail, Context, Result};
use cli::{parse_arguments, read_config};
use config::validate_config;
use record::PstratumMode;
use run::{run_host_view, run_user_container};
use std::fs;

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

fn validate_self_executable() -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let path = std::fs::read_link("/proc/self/exe").context("resolving the pstratum executable")?;
    let metadata = std::fs::symlink_metadata(&path)
        .with_context(|| format!("inspecting {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!(
            "pstratum executable is not a regular file: {}",
            path.display()
        );
    }
    if metadata.mode() & 0o111 == 0 {
        bail!("pstratum executable is not executable: {}", path.display());
    }
    if metadata.mode() & 0o022 != 0 {
        bail!(
            "pstratum executable must not be group/other writable: {}",
            path.display()
        );
    }
    let euid = unsafe { libc::geteuid() };
    let uid = unsafe { libc::getuid() };
    if euid == 0 && uid != 0 {
        if metadata.uid() != 0 {
            bail!(
                "setuid pstratum executable must be owned by root: {} (uid {})",
                path.display(),
                metadata.uid()
            );
        }
    } else if metadata.uid() != 0 && metadata.uid() != uid {
        bail!(
            "pstratum executable must be owned by root or the current user: {} (uid {})",
            path.display(),
            metadata.uid()
        );
    }
    Ok(())
}

fn run() -> Result<i32> {
    validate_self_executable()?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "--version-probe" {
        println!("pstratum {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    let (config_path, target, target_args) = parse_arguments(&args)?;
    let config = read_config(&config_path)?;
    validate_config(&config, &target)?;
    let root = config::absolute(&config.root, "store root")?;
    let root = fs::canonicalize(&root)
        .with_context(|| format!("resolving store root {}", root.display()))?;
    store_manifest::validate_runtime_policy(&root, &config)?;
    match config.mode {
        PstratumMode::HostView => run_host_view(&config, &target, &target_args),
        PstratumMode::UserContainer => run_user_container(&config, &target, &target_args),
    }
}
