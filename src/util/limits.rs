//! Resource ceilings for build steps: half of what the host offers.
use anyhow::Result;
use std::path::Path;

/// Resource ceilings applied to every build step. Zero means "no ceiling".
#[derive(Debug, Clone, Copy, Default)]
pub struct Limits {
    pub cpu_seconds: u64,
    pub address_space: u64,
    pub file_size: u64,
    pub open_files: u64,
    pub processes: u64,
}

static LIMIT_CPU: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static LIMIT_AS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static LIMIT_FSIZE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static LIMIT_NOFILE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static LIMIT_NPROC: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn set_limits(limits: Limits) {
    use std::sync::atomic::Ordering::Relaxed;
    LIMIT_CPU.store(limits.cpu_seconds, Relaxed);
    LIMIT_AS.store(limits.address_space, Relaxed);
    LIMIT_FSIZE.store(limits.file_size, Relaxed);
    LIMIT_NOFILE.store(limits.open_files, Relaxed);
    LIMIT_NPROC.store(limits.processes, Relaxed);
}

/// Divisor applied to host limits.
const LIMIT_DIVISOR: u64 = 2;

/// Lower bound for the open-file ceiling when the hard limit permits it.
const MIN_OPEN_FILES: u64 = 4096;

/// Floor for the process-count ceiling.
const MIN_PROCESSES: u64 = 32;

/// The ceilings a build gets when the configuration says nothing: half of what
/// this machine offers.
pub fn default_limits(work: &Path) -> Limits {
    // CPU time is not capped.
    let cpu_seconds = 0;
    let mut limits = Limits {
        cpu_seconds,
        ..Limits::default()
    };
    if let Some(total) = mem_total_bytes() {
        limits.address_space = total / LIMIT_DIVISOR;
    }
    if let Some(free) = free_bytes(work) {
        limits.file_size = free / LIMIT_DIVISOR;
    }
    if let Ok(hard) = open_file_hard_limit() {
        let half = hard / LIMIT_DIVISOR;
        limits.open_files = half.max(MIN_OPEN_FILES).min(hard);
    }
    limits.processes = default_process_limit();
    limits
}

/// A per-uid process ceiling. A finite inherited hard limit is halved; an
/// unlimited host gets a multiple of the available parallelism.
fn default_process_limit() -> u64 {
    // Safety: getrlimit writes into the provided structure.
    let mut current: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NPROC, &mut current) } == 0
        && current.rlim_max != libc::RLIM_INFINITY
        && current.rlim_max > 0
    {
        return (current.rlim_max as u64 / LIMIT_DIVISOR).max(MIN_PROCESSES);
    }
    let parallelism = std::thread::available_parallelism()
        .map(|count| count.get() as u64)
        .unwrap_or(1);
    parallelism.saturating_mul(8).max(MIN_PROCESSES)
}

fn mem_total_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

/// A build stops before the workspace filesystem is exhausted.
pub(crate) const MIN_FREE_BYTES: u64 = 256 * 1024 * 1024;

/// Returns an error when the filesystem holding `path` has too little free space.
pub(crate) fn ensure_free_space(path: &Path) -> Result<()> {
    ensure_free_space_for(path, MIN_FREE_BYTES)
}

/// Like [`ensure_free_space`], but the caller knows how much room the
/// operation needs. The message names the required headroom instead of the
/// generic build minimum.
pub(crate) fn ensure_free_space_for(path: &Path, needed: u64) -> Result<()> {
    if free_bytes(path).is_some_and(|free| free < needed) {
        anyhow::bail!(
            "the operation stopped because {} has less than {} MiB free",
            path.display(),
            needed.div_ceil(1024 * 1024)
        );
    }
    Ok(())
}

fn free_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let mut name = Vec::with_capacity(path.as_os_str().len() + 1);
    name.extend_from_slice(path.as_os_str().as_bytes());
    name.push(0);
    // Safety: statvfs writes into the provided structure and reads a NUL-terminated path.
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(name.as_ptr() as *const libc::c_char, &mut stats) };
    if rc != 0 {
        return None;
    }
    Some(stats.f_bavail as u64 * stats.f_frsize as u64)
}

fn open_file_hard_limit() -> Result<u64> {
    // Safety: getrlimit writes into the provided structure.
    let mut current: libc::rlimit = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut current) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(current.rlim_max as u64)
}

/// Applies the ceilings in the child, just before it execs.
pub(crate) fn apply_limits() -> std::io::Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    // Safety: setrlimit only reads the structure passed to it.
    unsafe {
        let pairs = [
            (libc::RLIMIT_CPU, LIMIT_CPU.load(Relaxed)),
            (libc::RLIMIT_AS, LIMIT_AS.load(Relaxed)),
            (libc::RLIMIT_FSIZE, LIMIT_FSIZE.load(Relaxed)),
            (libc::RLIMIT_NOFILE, LIMIT_NOFILE.load(Relaxed)),
            (libc::RLIMIT_NPROC, LIMIT_NPROC.load(Relaxed)),
        ];
        for (resource, value) in pairs {
            if value == 0 {
                continue;
            }
            let mut inherited = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(resource, &mut inherited) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let ceiling = ceiling_within(value, inherited.rlim_cur, inherited.rlim_max);
            let limit = libc::rlimit {
                rlim_cur: ceiling as libc::rlim_t,
                rlim_max: ceiling as libc::rlim_t,
            };
            if libc::setrlimit(resource, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// A requested ceiling, lowered to whatever the process already inherited.
///
/// The answer is the smallest of the request, the inherited hard limit and any
/// tighter limit already in force.
pub(crate) fn ceiling_within(requested: u64, inherited_soft: u64, inherited_hard: u64) -> u64 {
    let mut ceiling = requested;
    for inherited in [inherited_hard, inherited_soft] {
        if inherited != u64::MAX {
            ceiling = ceiling.min(inherited);
        }
    }
    ceiling
}

/// How long a single build step may run when the configuration says nothing.
const DEFAULT_BUILD_TIMEOUT_SECONDS: u64 = 3600;

/// How long a single build step may run before it is stopped.
pub fn build_timeout_seconds() -> u64 {
    std::env::var("PORTALIS_BUILD_TIMEOUT")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .unwrap_or(DEFAULT_BUILD_TIMEOUT_SECONDS)
}
