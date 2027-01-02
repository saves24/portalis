//! Member kinds and the fields a tar member carries.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Directory,
    Symlink,
    HardLink,
    /// A member that has no place in a source archive: device, fifo, socket, or
    /// a type this reader does not know.
    Unsupported(char),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub path: String,
    pub kind: Kind,
    pub size: u64,
    pub mode: u32,
    /// Owner id the archive records.
    pub uid: Option<u32>,
    /// Owner name the archive records, when non-empty.
    pub uname: Option<String>,
    /// Group id the archive records.
    pub gid: Option<u32>,
    /// Group name the archive records, when non-empty.
    pub gname: Option<String>,
    pub mtime: i64,
    pub link_target: Option<String>,
    /// Raw validated `security.capability` xattr declared by the archive.
    pub capability: Option<Vec<u8>>,
}
