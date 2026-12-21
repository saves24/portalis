use super::*;
use std::os::unix::fs::MetadataExt;

fn header(name: &str, mode: u32, size: u32, inode: u32, nlink: u32) -> Vec<u8> {
    let mut out = Vec::new();
    let fields = [
        inode,
        mode,
        0,
        0,
        nlink,
        0,
        size,
        0,
        0,
        0,
        0,
        (name.len() + 1) as u32,
        0,
    ];
    out.extend_from_slice(b"070701");
    for field in fields {
        out.extend_from_slice(format!("{field:08x}").as_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out.push(0);
    while out.len() & 3 != 0 {
        out.push(0);
    }
    out
}

fn member(name: &str, mode: u32, data: &[u8]) -> Vec<u8> {
    let mut out = header(name, mode, data.len() as u32, 1, 1);
    out.extend_from_slice(data);
    while out.len() & 3 != 0 {
        out.push(0);
    }
    out
}

#[test]
fn extracts_files_and_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let mut archive = Vec::new();
    archive.extend(member("pkg/hello", 0o100755, b"hello"));
    archive.extend(member("pkg/link", 0o120777, b"hello"));
    archive.extend(member("TRAILER!!!", 0, b""));
    let count = extract_cpio(&mut archive.as_slice(), dir.path()).unwrap();
    assert_eq!(count, 2);
    assert_eq!(
        std::fs::read(dir.path().join("pkg/hello")).unwrap(),
        b"hello"
    );
    assert_eq!(
        std::fs::read_link(dir.path().join("pkg/link")).unwrap(),
        Path::new("hello")
    );
}

#[test]
fn directory_modes_are_applied_after_members_and_strip_identity_bits() {
    let dir = tempfile::tempdir().unwrap();
    let mut archive = header("pkg", 0o041777, 0, 1, 1);
    archive.extend(member("pkg/hello", 0o104755, b"hello"));
    archive.extend(member("TRAILER!!!", 0, b""));
    extract_cpio(&mut archive.as_slice(), dir.path()).unwrap();
    assert_eq!(
        std::fs::read(dir.path().join("pkg/hello")).unwrap(),
        b"hello"
    );
    let directory_mode = std::fs::metadata(dir.path().join("pkg"))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(directory_mode, 0o1777);
    let file_mode = std::fs::metadata(dir.path().join("pkg/hello"))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(file_mode, 0o755);
}

#[test]
fn refuses_path_traversal() {
    let dir = tempfile::tempdir().unwrap();
    let mut archive = member("../outside", 0o100644, b"x");
    archive.extend(member("TRAILER!!!", 0, b""));
    assert!(extract_cpio(&mut archive.as_slice(), dir.path()).is_err());
}

#[test]
fn refuses_a_directory_member_through_a_package_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let victim = dir.path().join("victim");
    std::fs::create_dir(&victim).unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).unwrap();
    let target = victim.to_str().unwrap();
    let mut archive = member("link", 0o120777, target.as_bytes());
    archive.extend(header("link", 0o040777, 0, 2, 1));
    archive.extend(member("TRAILER!!!", 0, b""));
    assert!(extract_cpio(&mut archive.as_slice(), dir.path()).is_err());
    let mode = std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755, "the symlink target was chmodded");
}
fn stripped_header(index: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"07070X");
    out.extend_from_slice(format!("{index:08x}").as_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

fn stripped_member(index: u32, data: &[u8]) -> Vec<u8> {
    let mut out = stripped_header(index);
    out.extend_from_slice(data);
    while out.len() & 3 != 0 {
        out.push(0);
    }
    out
}

fn stripped_file(
    path: &str,
    mode: u32,
    size: u64,
    link: Option<&str>,
    device: u32,
    inode: u32,
) -> RpmPayloadFile {
    RpmPayloadFile {
        path: path.to_string(),
        mode,
        size,
        mtime: 0,
        link_target: link.map(str::to_string),
        device,
        inode,
        user: "root".to_string(),
        group: "root".to_string(),
    }
}

#[test]
fn extracts_stripped_files_directories_symlinks_and_hardlinks() {
    let dir = tempfile::tempdir().unwrap();
    let files = vec![
        stripped_file("/usr/bin/demo", 0o100755, 10, None, 1, 1),
        stripped_file("/usr/bin/demo-dir", 0o040755, 0, None, 1, 2),
        stripped_file(
            "/usr/bin/demo-link",
            0o120777,
            "/usr/bin/demo".len() as u64,
            Some("/usr/bin/demo"),
            1,
            3,
        ),
        stripped_file("/usr/bin/hard-a", 0o100644, 5, None, 1, 4),
        stripped_file("/usr/bin/hard-b", 0o100644, 5, None, 1, 4),
    ];
    let mut archive = Vec::new();
    archive.extend(stripped_member(0, b"0123456789"));
    archive.extend(stripped_member(1, b""));
    archive.extend(stripped_member(2, b"/usr/bin/demo"));
    archive.extend(stripped_member(3, b""));
    archive.extend(stripped_member(4, b"hello"));
    archive.extend(member("TRAILER!!!", 0, b""));
    let count = extract_stripped_cpio(&mut archive.as_slice(), dir.path(), &files).unwrap();
    assert_eq!(count, 5);
    assert_eq!(
        std::fs::read(dir.path().join("usr/bin/demo")).unwrap(),
        b"0123456789"
    );
    assert_eq!(
        std::fs::read_link(dir.path().join("usr/bin/demo-link")).unwrap(),
        Path::new("/usr/bin/demo")
    );
    assert!(dir.path().join("usr/bin/demo-dir").is_dir());
    let a = std::fs::metadata(dir.path().join("usr/bin/hard-a")).unwrap();
    let b = std::fs::metadata(dir.path().join("usr/bin/hard-b")).unwrap();
    assert_eq!(a.ino(), b.ino());
    assert_eq!(
        std::fs::metadata(dir.path().join("usr/bin/demo"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    assert_eq!(a.permissions().mode() & 0o777, 0o644);
}

#[test]
fn rejects_stripped_payload_errors() {
    let files = vec![stripped_file("/usr/bin/demo", 0o100755, 10, None, 1, 1)];
    let dir = tempfile::tempdir().unwrap();
    let mut missing = stripped_member(2, b"");
    missing.extend(member("TRAILER!!!", 0, b""));
    assert!(extract_stripped_cpio(&mut missing.as_slice(), dir.path(), &files).is_err());

    let dir = tempfile::tempdir().unwrap();
    let traversal_files = vec![stripped_file("/../outside", 0o100644, 1, None, 1, 1)];
    let mut traversal = stripped_member(0, b"x");
    traversal.extend(member("TRAILER!!!", 0, b""));
    assert!(
        extract_stripped_cpio(&mut traversal.as_slice(), dir.path(), &traversal_files).is_err()
    );

    let dir = tempfile::tempdir().unwrap();
    let mut truncated = stripped_header(0);
    truncated.extend_from_slice(b"short");
    assert!(extract_stripped_cpio(&mut truncated.as_slice(), dir.path(), &files).is_err());

    let dir = tempfile::tempdir().unwrap();
    let mut bad_trailer = stripped_member(0, b"0123456789");
    bad_trailer.extend(member("OTHER", 0, b""));
    assert!(extract_stripped_cpio(&mut bad_trailer.as_slice(), dir.path(), &files).is_err());

    let dir = tempfile::tempdir().unwrap();
    let no_trailer = stripped_member(0, b"0123456789");
    assert!(extract_stripped_cpio(&mut no_trailer.as_slice(), dir.path(), &files).is_err());
}
