use anyhow::{bail, Context, Result};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

use portalis::paths::Paths;
use portalis::portalisd::client::socket_path;
use portalis::portalisd::init::{initialize_locked, recover_missing_root, verify_required_layout};
use portalis::portalisd::lock::ReadLock;
use portalis::portalisd::protocol::{
    decode_header, decode_request, encode_response, Request, Response, RuntimeStatus, Status,
    VerifyReport, HEADER_LEN,
};
use portalis::portalisd::{pending, recovery, state, switches};

fn main() {
    if let Err(error) = run() {
        eprintln!("portalisd: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("portalisd must be run as root");
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.is_empty() {
        bail!("portalisd is an internal daemon and takes no arguments");
    }

    set_dumpable(false)?;

    let paths = Paths::new();
    paths.validate()?;
    let outcome = initialize_locked(&paths)?;
    println!("portalisd: {}", outcome.as_str());
    if outcome.as_str() == "attention-required" {
        bail!("Portalis data root needs manual attention; refusing to serve or modify it");
    }
    if outcome.as_str() == "already-initialized" {
        verify_required_layout(&paths)?;
    }
    serve(&paths)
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

fn acquire_daemon_lock(parent: &std::path::Path) -> Result<std::fs::File> {
    let path = parent.join("portalisd.lock");
    let file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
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
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let parent_meta =
        fs::symlink_metadata(parent).with_context(|| format!("reading {}", parent.display()))?;
    if !parent_meta.is_dir() || parent_meta.file_type().is_symlink() {
        bail!(
            "portalisd socket parent is not a directory: {}",
            parent.display()
        );
    }
    if parent_meta.uid() != 0 {
        bail!(
            "portalisd socket parent must be owned by root: {}",
            parent.display()
        );
    }
    fs::set_permissions(parent, fs::Permissions::from_mode(0o750))
        .with_context(|| format!("setting permissions on {}", parent.display()))?;
    let _daemon_lock = acquire_daemon_lock(parent)?;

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

    if let Err(error) = switches::apply_pending(paths) {
        eprintln!("portalisd: deferred switch apply failed: {error:#}");
    }
    if let Err(error) = state::refresh(paths) {
        eprintln!("portalisd: initial integrity state failed: {error:#}");
    }

    let maintenance_paths = paths.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
        match recover_missing_root(&maintenance_paths) {
            Ok(Some(outcome)) => {
                println!("portalisd: maintenance {}", outcome.as_str());
            }
            Ok(None) => {}
            Err(error) => eprintln!("portalisd: maintenance failed: {error:#}"),
        }
        let recovered = match recovery::recover(&maintenance_paths) {
            Ok(restored) if restored > 0 => {
                println!("portalisd: recovered {restored} interrupted path(s)");
                true
            }
            Ok(_) => true,
            Err(error) => {
                eprintln!("portalisd: journal recovery failed: {error:#}");
                false
            }
        };
        if !recovered {
            continue;
        }
        match switches::apply_pending(&maintenance_paths) {
            Ok(remaining) if remaining > 0 => {
                println!("portalisd: {remaining} deferred switch(es) still pending");
            }
            Ok(_) => {}
            Err(error) => eprintln!("portalisd: deferred switch apply failed: {error:#}"),
        }
        match state::refresh(&maintenance_paths) {
            Ok(record) => println!("portalisd: integrity state {}", record.state),
            Err(error) => eprintln!("portalisd: integrity state failed: {error:#}"),
        }
    });

    let listener =
        UnixListener::bind(&socket).with_context(|| format!("binding {}", socket.display()))?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting permissions on {}", socket.display()))?;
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
    if uid != 0 {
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
            let (runtime, integrity) = if read.is_some() {
                (
                    Some(portalis::portalisd::runtime::inspect(paths)),
                    state::read_state(paths),
                )
            } else {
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
            };
            Response::Status(Status {
                version: env!("CARGO_PKG_VERSION").into(),
                pid: std::process::id(),
                initialized: paths.data_root().join(".initialized").is_file(),
                needs_reinstall: paths.data_root().join("needs-reinstall").is_file(),
                runtime,
                integrity,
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
            let layout_ok = match verify_required_layout(paths) {
                Ok(()) => true,
                Err(error) => {
                    problems.push(format!("{error:#}"));
                    false
                }
            };
            if !paths.etc().join("layout-initialized").is_file() {
                problems.push("external initialization marker is missing".into());
            }
            match portalis::portalisd::integrity::problems(paths) {
                Ok(mut software) => problems.append(&mut software),
                Err(error) => problems.push(format!("software integrity scan failed: {error:#}")),
            }
            match pending::problems(paths) {
                Ok(mut staged) => problems.append(&mut staged),
                Err(error) => problems.push(format!("pending state scan failed: {error:#}")),
            }
            Response::Verify(VerifyReport {
                initialized: layout_ok,
                needs_reinstall: paths.data_root().join("needs-reinstall").is_file(),
                busy: false,
                problems,
            })
        }
    };
    write_response(&mut stream, &response)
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
