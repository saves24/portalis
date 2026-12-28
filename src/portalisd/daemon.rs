use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

use crate::paths::Paths;
use crate::portalisd::client::socket_path;
use crate::portalisd::init::{
    initialize_locked, recover_missing_root, verify_required_layout,
    verify_required_layout_without_store,
};
use crate::portalisd::lock::{InitLock, ReadLock};
use crate::portalisd::protocol::{
    decode_header, decode_request, encode_response, InspectionStatus, Request, Response,
    RuntimeStatus, Status, VerifyReport, HEADER_LEN,
};
use crate::portalisd::{pending, recovery, state};

const MONITOR_INTERVAL: Duration = Duration::from_secs(60);
const MONITOR_MAX_INTERVAL: Duration = Duration::from_secs(600);
const MONITOR_SLOW_SCAN: Duration = Duration::from_secs(5);

/// Metadata snapshot of one monitored path; used to skip integrity scans when
/// neither the stores directory nor the database changed since the last scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
struct IntegrityFingerprint {
    stores: Option<FileFingerprint>,
    db: Option<FileFingerprint>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileFingerprint {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

fn fingerprint_meta(path: &std::path::Path, follow_links: bool) -> Option<FileFingerprint> {
    let meta = if follow_links {
        fs::metadata(path).ok()?
    } else {
        fs::symlink_metadata(path).ok()?
    };
    Some(FileFingerprint {
        dev: meta.dev(),
        ino: meta.ino(),
        size: meta.len(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        ctime_sec: meta.ctime(),
        ctime_nsec: meta.ctime_nsec(),
    })
}

fn integrity_fingerprint(paths: &Paths) -> IntegrityFingerprint {
    IntegrityFingerprint {
        stores: fingerprint_meta(&paths.stores_dir(), false),
        db: fingerprint_meta(&paths.db_file(), true),
    }
}

/// Doubles the monitor interval when a scan took longer than 5 seconds (capped
/// at 10 minutes) and shrinks it back to the 60-second base otherwise.
fn next_monitor_interval(current: Duration, elapsed: Duration) -> Duration {
    if elapsed > MONITOR_SLOW_SCAN {
        std::cmp::min(current.saturating_mul(2), MONITOR_MAX_INTERVAL)
    } else {
        MONITOR_INTERVAL
    }
}

pub(crate) fn run() -> Result<()> {
    set_process_name()?;
    set_dumpable(false)?;

    let paths = Paths::detect()?;
    paths.validate()?;
    if paths.is_user() {
        let _lock = InitLock::acquire(&paths)?;
        paths.initialize_user_scope()?;
    } else {
        if unsafe { libc::geteuid() } != 0 {
            bail!("portalisd system scope requires root");
        }
        let outcome = initialize_locked(&paths)?;
        println!("portalisd: {}", outcome.as_str());
        if outcome.as_str() == "attention-required" {
            bail!("Portalis data root needs manual attention; refusing to serve or modify it");
        }
        if outcome.as_str() == "already-initialized" {
            verify_required_layout(&paths)?;
        }
    }
    serve(&paths)
}

fn set_process_name() -> Result<()> {
    // Safety: prctl only renames the current process in the kernel task list.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_NAME,
            c"portalisd".as_ptr() as libc::c_ulong,
            0,
            0,
            0,
        )
    };
    if rc != 0 {
        bail!("cannot set portalisd process name");
    }
    Ok(())
}

fn set_dumpable(enabled: bool) -> Result<()> {
    let value = if enabled { 1 } else { 0 };
    // Safety: prctl only changes the current process's dumpability.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, value, 0, 0, 0) };
    if rc != 0 {
        bail!("cannot set portalisd dumpability");
    }
    Ok(())
}

fn acquire_daemon_lock(parent: &std::path::Path, is_user: bool) -> Result<std::fs::File> {
    let path = parent.join("portalisd.lock");
    let file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    if is_user {
        let owner_uid = unsafe { libc::geteuid() };
        let meta = fs::metadata(&path).with_context(|| format!("reading {}", path.display()))?;
        if meta.uid() != owner_uid {
            bail!(
                "portalisd lock must be owned by uid {owner_uid}: {}",
                path.display()
            );
        }
        if meta.mode() & 0o022 != 0 {
            bail!(
                "portalisd lock must not be writable by group or other: {}",
                path.display()
            );
        }
    }
    // Safety: flock only inspects the valid file descriptor; the lock is
    // released when the daemon exits or closes the descriptor.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            bail!("another portalisd is already running");
        }
        return Err(error).with_context(|| format!("locking {}", path.display()));
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting permissions on {}", path.display()))?;
    Ok(file)
}

fn serve(paths: &Paths) -> Result<()> {
    let socket = socket_path(paths);
    let parent = socket
        .parent()
        .context("portalisd socket has no parent directory")?;
    let is_user = paths.is_user();
    if is_user {
        match fs::symlink_metadata(parent) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating {}", parent.display()))?;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                    .with_context(|| format!("securing {}", parent.display()))?;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", parent.display()))
            }
        }
    } else {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let parent_meta =
        fs::symlink_metadata(parent).with_context(|| format!("reading {}", parent.display()))?;
    if !parent_meta.is_dir() || parent_meta.file_type().is_symlink() {
        bail!(
            "portalisd socket parent is not a directory: {}",
            parent.display()
        );
    }
    if is_user {
        let owner_uid = unsafe { libc::geteuid() };
        if parent_meta.uid() != owner_uid {
            bail!(
                "portalisd socket parent must be owned by uid {owner_uid}: {}",
                parent.display()
            );
        }
        if parent_meta.mode() & 0o022 != 0 {
            bail!(
                "portalisd socket parent must not be writable by group or other: {}",
                parent.display()
            );
        }
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("setting permissions on {}", parent.display()))?;
    } else {
        if parent_meta.uid() != 0 {
            bail!(
                "portalisd socket parent must be owned by root: {}",
                parent.display()
            );
        }
        fs::set_permissions(parent, fs::Permissions::from_mode(0o750))
            .with_context(|| format!("setting permissions on {}", parent.display()))?;
    }
    let _daemon_lock = acquire_daemon_lock(parent, is_user)?;

    match fs::symlink_metadata(&socket) {
        Ok(metadata) if metadata.file_type().is_socket() => {
            fs::remove_file(&socket)
                .with_context(|| format!("removing stale {}", socket.display()))?;
        }
        Ok(_) => bail!("refusing to replace non-socket path {}", socket.display()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("checking {}", socket.display()));
        }
    }

    if let Err(error) = state::refresh(paths) {
        eprintln!("portalisd: initial integrity state failed: {error:#}");
        if let Err(write_error) = state::record_failure(paths, &error) {
            eprintln!("portalisd: failed to record integrity failure state: {write_error:#}");
        }
    }

    let monitor_paths = paths.clone();
    std::thread::spawn(move || {
        let mut interval = MONITOR_INTERVAL;
        let mut last_fingerprint = IntegrityFingerprint::default();
        loop {
            std::thread::sleep(interval);
            if !monitor_paths.data_root().is_dir() {
                continue;
            }
            let fingerprint = integrity_fingerprint(&monitor_paths);
            if fingerprint == last_fingerprint {
                continue;
            }
            let started = Instant::now();
            let mut result = state::refresh(&monitor_paths);
            if matches!(&result, Ok(record) if record.busy) {
                std::thread::sleep(std::time::Duration::from_secs(5));
                result = state::refresh(&monitor_paths);
            }
            let elapsed = started.elapsed();
            last_fingerprint = fingerprint;
            interval = next_monitor_interval(interval, elapsed);
            match result {
                Ok(record) if record.busy => println!("portalisd: integrity monitor busy"),
                Ok(record) => println!("portalisd: integrity state {}", record.state),
                Err(error) => {
                    eprintln!("portalisd: integrity monitor failed: {error:#}");
                    if let Err(write_error) = state::record_failure(&monitor_paths, &error) {
                        eprintln!(
                            "portalisd: failed to record integrity failure state: {write_error:#}"
                        );
                    }
                }
            }
        }
    });

    let maintenance_paths = paths.clone();
    std::thread::spawn(move || {
        // Stagger the first wake-up 20 seconds past the integrity monitor's lock.
        std::thread::sleep(std::time::Duration::from_secs(20));
        loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
            match recover_missing_root(&maintenance_paths) {
                Ok(Some(outcome)) => {
                    println!("portalisd: maintenance {}", outcome.as_str());
                }
                Ok(None) => {}
                Err(error) => eprintln!("portalisd: maintenance failed: {error:#}"),
            }
            match recovery::recover(&maintenance_paths) {
                Ok(restored) if restored > 0 => {
                    println!("portalisd: recovered {restored} interrupted path(s)");
                }
                Ok(_) => {}
                Err(error) => eprintln!("portalisd: journal recovery failed: {error:#}"),
            }
        }
    });

    let listener =
        UnixListener::bind(&socket).with_context(|| format!("binding {}", socket.display()))?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting permissions on {}", socket.display()))?;
    if paths.is_user() {
        let owner_uid = unsafe { libc::geteuid() };
        let socket_meta = fs::symlink_metadata(&socket)
            .with_context(|| format!("reading {}", socket.display()))?;
        if !socket_meta.file_type().is_socket() {
            bail!(
                "portalisd socket path is not a socket: {}",
                socket.display()
            );
        }
        if socket_meta.uid() != owner_uid {
            bail!(
                "portalisd socket must be owned by uid {owner_uid}: {}",
                socket.display()
            );
        }
        if socket_meta.mode() & 0o022 != 0 {
            bail!(
                "portalisd socket must not be writable by group or other: {}",
                socket.display()
            );
        }
    }
    println!("portalisd: listening on {}", socket.display());

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if let Err(error) = handle(stream, paths) {
                    eprintln!("portalisd: request failed: {error:#}");
                }
            }
            Err(error) => eprintln!("portalisd: accept failed: {error}"),
        }
    }
    Ok(())
}

fn read_exact_deadline(
    stream: &mut UnixStream,
    buffer: &mut [u8],
    deadline: Instant,
) -> Result<()> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .context("portalisd request timed out")?;
        stream
            .set_read_timeout(Some(remaining))
            .context("setting request read timeout")?;
        match stream.read(&mut buffer[offset..]) {
            Ok(0) => {
                bail!("portalisd client closed the connection before the request was complete")
            }
            Ok(read) => offset += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                bail!("portalisd request timed out")
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn handle(mut stream: UnixStream, paths: &Paths) -> Result<()> {
    let uid = peer_uid(&stream)?;
    if paths.is_user() {
        if uid != unsafe { libc::geteuid() } {
            let response = Response::Error {
                message: "portalisd only accepts requests from its owner".into(),
            };
            write_response(&mut stream, &response)?;
            return Ok(());
        }
    } else if uid != 0 {
        let response = Response::Error {
            message: "portalisd only accepts root requests".into(),
        };
        write_response(&mut stream, &response)?;
        return Ok(());
    }

    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .context("setting response write timeout")?;
    let deadline = Instant::now() + Duration::from_secs(5);

    let mut header = [0u8; HEADER_LEN];
    read_exact_deadline(&mut stream, &mut header, deadline).context("reading request header")?;
    let (_, kind, length) = decode_header(&header).map_err(anyhow::Error::msg)?;
    let mut payload = vec![0u8; length];
    read_exact_deadline(&mut stream, &mut payload, deadline).context("reading request payload")?;
    let request = match decode_request(kind, &payload) {
        Ok(request) => request,
        Err(message) => {
            write_response(&mut stream, &Response::Error { message })?;
            return Ok(());
        }
    };

    let response = match request {
        Request::Status => {
            let read = ReadLock::try_acquire(paths)?;
            let busy = read.is_none();
            let (runtime, integrity) = if busy {
                (
                    Some(RuntimeStatus {
                        backend: "busy".into(),
                        path: paths.pstratum().to_string_lossy().to_string(),
                        version: None,
                        ok: false,
                        problem: Some("write transaction is in progress".into()),
                    }),
                    Some("busy".into()),
                )
            } else {
                (
                    Some(crate::portalisd::runtime::inspect(paths)),
                    state::read_state(paths),
                )
            };
            let inspection = match state::read_record(paths) {
                Some(record) => Some(record.inspection(busy)),
                None if busy => Some(InspectionStatus {
                    state: "busy".into(),
                    checked_at: 0,
                    healthy: false,
                    busy: true,
                    problems: Vec::new(),
                }),
                None => None,
            };
            Response::Status(Status {
                version: env!("CARGO_PKG_VERSION").into(),
                pid: std::process::id(),
                initialized: paths.data_root().join(".initialized").is_file(),
                needs_reinstall: paths.data_root().join("needs-reinstall").is_file(),
                runtime,
                integrity,
                inspection,
            })
        }
        Request::Verify => {
            let Some(_read) = ReadLock::try_acquire(paths)? else {
                return write_response(
                    &mut stream,
                    &Response::Verify(VerifyReport {
                        initialized: paths.data_root().join(".initialized").is_file(),
                        needs_reinstall: paths.data_root().join("needs-reinstall").is_file(),
                        busy: true,
                        problems: vec!["busy: a write transaction is in progress".into()],
                    }),
                );
            };
            let mut problems = Vec::new();
            let layout_ok = match verify_required_layout_without_store(paths) {
                Ok(()) => true,
                Err(error) => {
                    problems.push(format!("{error:#}"));
                    false
                }
            };
            let (problems, initialized) = apply_store_findings(
                problems,
                layout_ok,
                crate::portalisd::integrity::scan_uncached(paths),
            );
            let mut problems = problems;
            problems.extend(crate::profile::integrity_problems(paths));
            match pending::problems(paths) {
                Ok(mut staged) => problems.append(&mut staged),
                Err(error) => problems.push(format!("pending state scan failed: {error:#}")),
            }
            Response::Verify(VerifyReport {
                initialized,
                needs_reinstall: paths.data_root().join("needs-reinstall").is_file(),
                busy: false,
                problems,
            })
        }
    };
    write_response(&mut stream, &response)
}

/// Applies a single uncached store scan to the verify problems: only definite
/// failures clear `initialized`; unverified/manifest-missing stay informational.
fn apply_store_findings(
    mut problems: Vec<String>,
    initialized: bool,
    scan: Result<(Vec<String>, crate::portalisd::integrity::IntegrityFindings)>,
) -> (Vec<String>, bool) {
    let mut initialized = initialized;
    match scan {
        Ok((messages, findings)) => {
            problems.extend(messages);
            if !findings.failures.is_empty() {
                initialized = false;
                problems.push(format!(
                    "Portalis software integrity check failed:\n{}",
                    findings.failures.join("\n")
                ));
            }
        }
        Err(error) => {
            initialized = false;
            problems.push(format!("software integrity scan failed: {error:#}"));
        }
    }
    (problems, initialized)
}

fn write_response(stream: &mut UnixStream, response: &Response) -> Result<()> {
    let frame = encode_response(response).map_err(anyhow::Error::msg)?;
    stream.write_all(&frame).context("writing response")?;
    Ok(())
}

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut _ as *mut libc::c_void,
            &mut length,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(credentials.uid)
}
