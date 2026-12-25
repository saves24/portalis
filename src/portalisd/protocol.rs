//! Versioned, length-prefixed IPC between moirse and portalisd.

use serde::{Deserialize, Serialize};

pub const SOCKET_PATH: &str = "/run/portalis/portalisd.sock";
pub const MAGIC: [u8; 8] = *b"PORTALSD";
pub const VERSION: u16 = 1;
pub const MAX_PAYLOAD: usize = 64 * 1024;
pub const HEADER_LEN: usize = 16;

const KIND_REQUEST: u16 = 1;
const KIND_RESPONSE: u16 = 2;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "snake_case")]
pub enum Request {
    Status,
    Verify,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "snake_case")]
pub enum Response {
    Status(Status),
    Verify(VerifyReport),
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub pid: u32,
    pub initialized: bool,
    pub needs_reinstall: bool,
    #[serde(default)]
    pub runtime: Option<RuntimeStatus>,
    #[serde(default)]
    pub integrity: Option<String>,
    #[serde(default)]
    pub inspection: Option<InspectionStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectionStatus {
    pub state: String,
    pub checked_at: u64,
    pub healthy: bool,
    pub busy: bool,
    #[serde(default)]
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeStatus {
    pub backend: String,
    pub path: String,
    pub version: Option<String>,
    pub ok: bool,
    pub problem: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub initialized: bool,
    pub needs_reinstall: bool,
    /// True when a writer was active and this report could not perform a
    /// reliable integrity scan.
    #[serde(default)]
    pub busy: bool,
    pub problems: Vec<String>,
}

pub fn encode(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
    frame.extend_from_slice(&MAGIC);
    frame.extend_from_slice(&VERSION.to_be_bytes());
    frame.extend_from_slice(&kind.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

pub fn decode_header(header: &[u8; HEADER_LEN]) -> Result<(u16, u16, usize), String> {
    if header[0..8] != MAGIC {
        return Err("bad portalisd protocol magic".into());
    }
    let version = u16::from_be_bytes([header[8], header[9]]);
    if version != VERSION {
        return Err(format!("unsupported portalisd protocol version {version}"));
    }
    let kind = u16::from_be_bytes([header[10], header[11]]);
    let length = u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
    if length > MAX_PAYLOAD {
        return Err("portalisd payload is too large".into());
    }
    Ok((version, kind, length))
}

pub fn encode_request(request: &Request) -> Result<Vec<u8>, String> {
    let payload = serde_json::to_vec(request).map_err(|error| error.to_string())?;
    Ok(encode(KIND_REQUEST, &payload))
}

pub fn encode_response(response: &Response) -> Result<Vec<u8>, String> {
    let payload = serde_json::to_vec(response).map_err(|error| error.to_string())?;
    Ok(encode(KIND_RESPONSE, &payload))
}

pub fn decode_request(kind: u16, payload: &[u8]) -> Result<Request, String> {
    if kind != KIND_REQUEST {
        return Err("unexpected portalisd message kind".into());
    }
    serde_json::from_slice(payload).map_err(|error| error.to_string())
}

pub fn decode_response(kind: u16, payload: &[u8]) -> Result<Response, String> {
    if kind != KIND_RESPONSE {
        return Err("unexpected portalisd response kind".into());
    }
    serde_json::from_slice(payload).map_err(|error| error.to_string())
}
