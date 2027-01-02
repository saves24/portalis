//! Recognising ELF files by their magic bytes.

use std::path::Path;

pub(crate) fn elf_header(path: &Path) -> Option<[u8; 18]> {
    use std::io::Read;
    let mut header = [0u8; 18];
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() {
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
    file.read_exact(&mut header).ok()?;
    (&header[..4] == b"\x7fELF").then_some(header)
}

pub(crate) fn is_elf(path: &Path) -> bool {
    elf_header(path).is_some()
}
