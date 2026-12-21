use super::*;
use std::ffi::CString;
use std::os::unix::fs::PermissionsExt;

fn temp_executable(name: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "portalis-pstratum-cap-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("app");
    fs::write(&path, b"test").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    (dir, path)
}

fn set_capability(path: &Path) -> bool {
    let mut value = [0u8; 20];
    value[..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
    let name = CString::new("security.capability").unwrap();
    let path_c = CString::new(path.to_str().unwrap()).unwrap();
    unsafe {
        libc::setxattr(
            path_c.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        ) == 0
    }
}

#[test]
fn rejects_privileged_mode_and_file_capability() {
    let (dir, path) = temp_executable("checks");
    assert!(reject_privileged_executable(&path).is_ok());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o4755)).unwrap();
    assert!(reject_privileged_executable(&path).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    if set_capability(&path) {
        let error = reject_privileged_executable(&path).unwrap_err().to_string();
        assert!(error.contains("security.capability"), "{error}");
        assert!(open_checked_executable(&path, "store ELF loader").is_err());
    }
    let _ = fs::remove_dir_all(&dir);
}
