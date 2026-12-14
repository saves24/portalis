//! Read-only client for the local portalisd socket.

use std::io::{Read, Write};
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

fn request(paths: &Paths, request: Request, timeout: Duration) -> Result<Response> {
    let socket = socket_path(paths);
    let mut stream = UnixStream::connect(&socket)
        .with_context(|| format!("connecting to {}", socket.display()))?;
    stream
        .set_read_timeout(Some(timeout))
        .context("setting portalisd read timeout")?;
    stream
        .set_write_timeout(Some(timeout))
        .context("setting portalisd write timeout")?;
    let frame = encode_request(&request).map_err(anyhow::Error::msg)?;
    stream.write_all(&frame).context("writing portalisd request")?;

    let mut header = [0u8; HEADER_LEN];
    stream.read_exact(&mut header).context("reading portalisd header")?;
    let (_, kind, length) = decode_header(&header).map_err(anyhow::Error::msg)?;
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload).context("reading portalisd payload")?;
    decode_response(kind, &payload).map_err(anyhow::Error::msg)
}
