//! Read-only client for the local portalisd socket.

use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::paths::Paths;
use crate::portalisd::protocol::{
    decode_header, decode_response, encode_request, Request, Response, Status, VerifyReport,
    HEADER_LEN, SOCKET_PATH,
};

pub fn socket_path(paths: &Paths) -> std::path::PathBuf {
    if paths.is_user() {
        return paths.state_dir().join("portalisd").join("portalisd.sock");
    }
    paths.under_path(Path::new(SOCKET_PATH))
}

pub fn status(paths: &Paths, timeout: Duration) -> Result<Status> {
    match request(paths, Request::Status, timeout)? {
        Response::Status(status) => Ok(status),
        Response::Error { message } => bail!("portalisd: {message}"),
        Response::Verify(_) => bail!("portalisd: unexpected verify response"),
    }
}

pub fn verify(paths: &Paths, timeout: Duration) -> Result<VerifyReport> {
    match request(paths, Request::Verify, timeout)? {
        Response::Verify(report) => Ok(report),
        Response::Error { message } => bail!("portalisd: {message}"),
        Response::Status(_) => bail!("portalisd: unexpected status response"),
    }
}

fn connect_timeout(socket: &Path, timeout: Duration) -> Result<UnixStream> {
    let bytes = socket.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    let path_offset = {
        let base = &address as *const _ as usize;
        let path = &address.sun_path as *const _ as usize;
        path - base
    };
    let available = std::mem::size_of::<libc::sockaddr_un>().saturating_sub(path_offset);
    if bytes.is_empty() || bytes.len() >= available {
        bail!("portalisd socket path is too long: {}", socket.display());
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes.iter()) {
        *slot = *byte as libc::c_char;
    }
    let length = (path_offset + bytes.len() + 1) as libc::socklen_t;
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("opening a socket for {}", socket.display()));
    }
    let close_fd = |fd: libc::c_int| unsafe {
        libc::close(fd);
    };
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
    if flags < 0 {
        let error = io::Error::last_os_error();
        close_fd(fd);
        return Err(error).with_context(|| format!("configuring {}", socket.display()));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        let error = io::Error::last_os_error();
        close_fd(fd);
        return Err(error).with_context(|| format!("configuring {}", socket.display()));
    }
    let rc = unsafe { libc::connect(fd, &address as *const _ as *const libc::sockaddr, length) };
    if rc != 0 {
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::WouldBlock
            && error.raw_os_error() != Some(libc::EINPROGRESS)
        {
            close_fd(fd);
            return Err(error).with_context(|| format!("connecting to {}", socket.display()));
        }
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        let ready = unsafe { libc::poll(&mut poll, 1, timeout_ms) };
        if ready == 0 {
            close_fd(fd);
            bail!("timed out connecting to {}", socket.display());
        }
        if ready < 0 {
            let error = io::Error::last_os_error();
            close_fd(fd);
            return Err(error).with_context(|| format!("connecting to {}", socket.display()));
        }
        let mut socket_error: libc::c_int = 0;
        let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut socket_error as *mut _ as *mut libc::c_void,
                &mut length,
            )
        };
        if rc != 0 {
            let error = io::Error::last_os_error();
            close_fd(fd);
            return Err(error).with_context(|| format!("connecting to {}", socket.display()));
        }
        if socket_error != 0 {
            close_fd(fd);
            return Err(io::Error::from_raw_os_error(socket_error))
                .with_context(|| format!("connecting to {}", socket.display()));
        }
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags) } < 0 {
        let error = io::Error::last_os_error();
        close_fd(fd);
        return Err(error).with_context(|| format!("restoring {}", socket.display()));
    }
    Ok(unsafe { UnixStream::from_raw_fd(fd) })
}

/// Reads a response chunk, mapping socket read timeouts to an explicit error
/// while preserving context for other failures.
fn read_response(
    stream: &mut UnixStream,
    buffer: &mut [u8],
    timeout: Duration,
    what: &str,
) -> Result<()> {
    match stream.read_exact(buffer) {
        Ok(()) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Err(anyhow::anyhow!(
                "timed out waiting for portalisd response after {timeout:?} (reading portalisd {what})"
            ))
        }
        Err(error) => Err(error).with_context(|| format!("reading portalisd {what}")),
    }
}

fn request(paths: &Paths, request: Request, timeout: Duration) -> Result<Response> {
    let socket = socket_path(paths);
    let mut stream = connect_timeout(&socket, timeout)?;
    stream
        .set_read_timeout(Some(timeout))
        .context("setting portalisd read timeout")?;
    stream
        .set_write_timeout(Some(timeout))
        .context("setting portalisd write timeout")?;
    let frame = encode_request(&request).map_err(anyhow::Error::msg)?;
    stream
        .write_all(&frame)
        .context("writing portalisd request")?;

    let mut header = [0u8; HEADER_LEN];
    read_response(&mut stream, &mut header, timeout, "header")?;
    let (_, kind, length) = decode_header(&header).map_err(anyhow::Error::msg)?;
    let mut payload = vec![0u8; length];
    read_response(&mut stream, &mut payload, timeout, "payload")?;
    decode_response(kind, &payload).map_err(anyhow::Error::msg)
}
