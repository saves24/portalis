//! pstratum: a small, non-setuid, Portalis-only Linux launcher runtime.

#[path = "../../file_capability.rs"]
mod file_capability;
#[path = "../../lsm.rs"]
#[allow(dead_code)]
mod lsm;
#[path = "../../pax.rs"]
mod pax;
#[path = "../protocol.rs"]
mod protocol;

mod cli;
mod config;
mod exec;
mod inspect;
#[path = "../isolation.rs"]
mod isolation;
mod protection;
mod record;
mod run;
mod store_manifest;

use anyhow::Result;
use cli::{parse_arguments, read_config};
use config::validate_config;
use run::run_host_view;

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
    let (config_path, target, target_args) = parse_arguments(&args)?;
    let config = read_config(&config_path)?;
    validate_config(&config, &target)?;
    let isolation = isolation::Isolation::create(isolation::IsolationConfig::runtime_default())?;
    let result = run_host_view(&config, &target, &target_args, &isolation);
    drop(isolation);
    result
}
