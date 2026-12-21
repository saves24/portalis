use super::unpack;

#[test]
fn rejects_apk_v3_adb_magic() {
    let work = tempfile::tempdir().unwrap();
    let archive = work.path().join("package.apk");
    std::fs::write(&archive, b"ADB.\0\0\0\0").unwrap();
    let mut file = std::fs::File::open(&archive).unwrap();
    let dest = work.path().join("root");
    std::fs::create_dir(&dest).unwrap();
    let error = unpack(&mut file, &dest).unwrap_err().to_string();
    assert!(error.contains("APK v3"), "{error}");
}
