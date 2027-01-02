//! Iterating tar headers, extended metadata and member data.

use anyhow::{bail, Result};
use std::io::{Read, Write};

use super::parse::{
    c_string, header_name, max_unpacked_bytes, padding, parse_number, pax_records, read_block,
    read_body, read_text, skip_bytes, verify_checksum, MAX_HEADERS, MAX_METADATA_TOTAL,
};
use super::types::{Kind, Member};

/// Walks the headers, leaving the member data for the caller to consume.
pub(super) struct Cursor<R: Read> {
    pub(super) reader: R,
    long_name: Option<String>,
    long_link: Option<String>,
    pax_path: Option<String>,
    pax_link: Option<String>,
    pax_size: Option<u64>,
    pax_mtime: Option<i64>,
    pax_uid: Option<u32>,
    pax_gid: Option<u32>,
    pax_uname: Option<String>,
    pax_gname: Option<String>,
    pax_capability: Option<Vec<u8>>,
    global_uid: Option<u32>,
    global_gid: Option<u32>,
    global_uname: Option<String>,
    global_gname: Option<String>,
    metadata: u64,
    pub(super) headers: usize,
}

impl<R: Read> Cursor<R> {
    pub(super) fn new(reader: R) -> Self {
        Self {
            reader,
            long_name: None,
            long_link: None,
            pax_path: None,
            pax_link: None,
            pax_size: None,
            pax_mtime: None,
            pax_uid: None,
            pax_gid: None,
            pax_uname: None,
            pax_gname: None,
            pax_capability: None,
            global_uid: None,
            global_gid: None,
            global_uname: None,
            global_gname: None,
            metadata: 0,
            headers: 0,
        }
    }

    /// Counts every block header, extended ones included, against `MAX_HEADERS`.
    pub(super) fn count_header(&mut self) -> Result<()> {
        self.headers += 1;
        if self.headers > MAX_HEADERS {
            bail!("archive holds more than {MAX_HEADERS} headers");
        }
        Ok(())
    }

    /// Adds a metadata block's size to the `MAX_METADATA_TOTAL` budget.
    fn count_metadata(&mut self, size: u64) -> Result<()> {
        self.metadata = self.metadata.saturating_add(size);
        if self.metadata > MAX_METADATA_TOTAL {
            bail!("archive carries more than {MAX_METADATA_TOTAL} bytes of metadata");
        }
        Ok(())
    }

    /// Consumes an extended header, answering whether it was one.
    fn consume_metadata(&mut self, typeflag: char, size: u64) -> Result<bool> {
        match typeflag {
            'L' => {
                self.long_name = Some(read_text(&mut self.reader, size)?);
            }
            'K' => {
                self.long_link = Some(read_text(&mut self.reader, size)?);
            }
            'x' => {
                let body = read_body(&mut self.reader, size)?;
                if let Some(capability) =
                    crate::file_capability::pax_body_security_capability(&body)?
                {
                    if let Some(existing) = &self.pax_capability {
                        if existing != &capability {
                            bail!("archive carries conflicting security.capability PAX headers");
                        }
                    }
                    self.pax_capability = Some(capability);
                }
                let records = pax_records(&body)?;
                // Sparse members describe holes this reader does not rebuild.
                if records
                    .iter()
                    .any(|(name, _)| name.starts_with("GNU.sparse."))
                {
                    bail!("archive uses GNU sparse metadata, which this reader does not support");
                }
                for (name, value) in records {
                    match name.as_str() {
                        "path" => self.pax_path = Some(value),
                        "linkpath" => self.pax_link = Some(value),
                        // The extended header overrides the block header.
                        "size" => {
                            let size = value.trim().parse::<u64>().map_err(|_| {
                                anyhow::anyhow!("archive PAX size is not a non-negative integer")
                            })?;
                            let ceiling = max_unpacked_bytes();
                            if size > ceiling {
                                bail!(
                                    "archive declares a {size} byte member, past the \
                                     {ceiling} byte limit"
                                );
                            }
                            self.pax_size = Some(size);
                        }
                        "mtime" => {
                            let mtime = value
                                .split('.')
                                .next()
                                .and_then(|part| part.parse::<i64>().ok())
                                .ok_or_else(|| anyhow::anyhow!("archive PAX mtime is invalid"))?;
                            self.pax_mtime = Some(mtime);
                        }
                        "uid" => self.pax_uid = Some(parse_pax_id("uid", value.trim())?),
                        "gid" => self.pax_gid = Some(parse_pax_id("gid", value.trim())?),
                        "uname" => {
                            self.pax_uname = Some(value).filter(|value| !value.is_empty());
                        }
                        "gname" => {
                            self.pax_gname = Some(value).filter(|value| !value.is_empty());
                        }
                        "atime" | "ctime" | "charset" => {}
                        // Ignore unknown extended keys.
                        _other => {}
                    }
                }
            }
            'g' => {
                let body = read_body(&mut self.reader, size)?;
                if crate::file_capability::pax_body_security_capability(&body)?.is_some() {
                    bail!(
                        "archive carries a security.capability global PAX xattr; global file capabilities are not supported"
                    );
                }
                for (name, value) in pax_records(&body)? {
                    match name.as_str() {
                        "uid" => self.global_uid = Some(parse_pax_id("uid", value.trim())?),
                        "gid" => self.global_gid = Some(parse_pax_id("gid", value.trim())?),
                        "uname" => {
                            self.global_uname = Some(value).filter(|value| !value.is_empty());
                        }
                        "gname" => {
                            self.global_gname = Some(value).filter(|value| !value.is_empty());
                        }
                        "path" | "linkpath" => bail!(
                            "archive sets {name} in a global pax header, \
                             which this reader does not support"
                        ),
                        _ if name.starts_with("GNU.sparse.") => bail!(
                            "archive sets {name} in a global pax header, \
                             which this reader does not support"
                        ),
                        _ => {}
                    }
                }
            }
            _ => return Ok(false),
        }
        self.count_metadata(size)?;
        Ok(true)
    }

    /// Builds the member the current header describes.
    fn build_member(
        &mut self,
        header: &[u8; 512],
        typeflag: char,
        size: u64,
        mode: u32,
    ) -> Result<Member> {
        let path = match self.pax_path.take() {
            Some(path) => path,
            None => match self.long_name.take() {
                Some(name) => name,
                None => header_name(header)?,
            },
        };
        // Drop a long name no member consumed.
        self.long_name = None;
        let kind = match typeflag {
            '0' | '\0' | '7' => Kind::File,
            '5' => Kind::Directory,
            '2' => Kind::Symlink,
            '1' => Kind::HardLink,
            other => Kind::Unsupported(other),
        };
        let link_target = match kind {
            Kind::Symlink | Kind::HardLink => Some(match self.pax_link.take() {
                Some(link) => link,
                None => match self.long_link.take() {
                    Some(link) => link,
                    None => c_string(&header[157..257])?,
                },
            }),
            _ => None,
        };
        self.long_link = None;
        self.pax_link = None;
        let mtime = self
            .pax_mtime
            .take()
            .unwrap_or_else(|| parse_number(&header[136..148]).unwrap_or(0) as i64);
        let size = self.pax_size.take().unwrap_or(size);
        let header_uid = u32::try_from(parse_number(&header[108..116])?)
            .map_err(|_| anyhow::anyhow!("archive member uid does not fit in 32 bits"))?;
        let header_gid = u32::try_from(parse_number(&header[116..124])?)
            .map_err(|_| anyhow::anyhow!("archive member gid does not fit in 32 bits"))?;
        let header_uname = c_string(&header[265..297])?.trim_end().to_string();
        let header_gname = c_string(&header[297..329])?.trim_end().to_string();
        let uid = self
            .pax_uid
            .take()
            .or(self.global_uid)
            .unwrap_or(header_uid);
        let gid = self
            .pax_gid
            .take()
            .or(self.global_gid)
            .unwrap_or(header_gid);
        let uname = self
            .pax_uname
            .take()
            .or_else(|| self.global_uname.clone())
            .or_else(|| (!header_uname.is_empty()).then_some(header_uname));
        let gname = self
            .pax_gname
            .take()
            .or_else(|| self.global_gname.clone())
            .or_else(|| (!header_gname.is_empty()).then_some(header_gname));
        Ok(Member {
            path,
            kind,
            size,
            mode,
            uid: Some(uid),
            uname,
            gid: Some(gid),
            gname,
            mtime,
            link_target,
            capability: self.pax_capability.take(),
        })
    }

    /// Returns the next member, or `None` at the end of the archive.
    pub(super) fn next(&mut self) -> Result<Option<Member>> {
        loop {
            let Some(header) = read_block(&mut self.reader)? else {
                bail!("archive ends without an end-of-archive marker");
            };
            if header.iter().all(|byte| *byte == 0) {
                // The archive ends with two zero blocks.
                match read_block(&mut self.reader)? {
                    None => anyhow::bail!("archive ends after one zero block"),
                    Some(second) if second.iter().all(|byte| *byte == 0) => return Ok(None),
                    Some(_) => anyhow::bail!("data after the end-of-archive marker"),
                }
            }
            self.count_header()?;
            verify_checksum(&header)?;

            let typeflag = header[156] as char;
            let size = parse_number(&header[124..136])?;
            let mode = u32::try_from(parse_number(&header[100..108])?)
                .map_err(|_| anyhow::anyhow!("archive member mode does not fit in 32 bits"))?;

            if self.consume_metadata(typeflag, size)? {
                continue;
            }
            return self.build_member(&header, typeflag, size, mode).map(Some);
        }
    }

    pub(super) fn copy_data<W: Write>(&mut self, size: u64, out: &mut W) -> Result<()> {
        let mut left = size;
        let mut buffer = [0u8; 8192];
        while left > 0 {
            let want = left.min(buffer.len() as u64) as usize;
            self.reader.read_exact(&mut buffer[..want])?;
            out.write_all(&buffer[..want])?;
            left -= want as u64;
        }
        skip_bytes(&mut self.reader, padding(size))
    }

    pub(super) fn skip_data(&mut self, size: u64) -> Result<()> {
        skip_bytes(&mut self.reader, size)?;
        skip_bytes(&mut self.reader, padding(size))
    }
}

fn parse_pax_id(name: &str, value: &str) -> Result<u32> {
    let parsed = value.parse::<u64>().map_err(|_| {
        anyhow::anyhow!("archive pax {name} is not a valid unsigned number: {value:?}")
    })?;
    u32::try_from(parsed)
        .map_err(|_| anyhow::anyhow!("archive pax {name} does not fit in 32 bits: {value:?}"))
}
