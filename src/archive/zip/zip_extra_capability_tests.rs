use super::scan_zip_extra_data;

#[test]
fn rejects_unknown_extra_field_and_capability_marker() {
    assert!(scan_zip_extra_data(&[0xef, 0xbe, 0x01, 0x00, 0x78], "member").is_err());
    let mut field = vec![0x0d, 0x00, 0x18, 0x00];
    field.extend_from_slice(b"security.capability");
    field.extend_from_slice(&[0u8; 24 - b"security.capability".len()]);
    assert!(scan_zip_extra_data(&field, "member").is_err());
    assert!(scan_zip_extra_data(&[0x55, 0x54, 0x00, 0x00], "member").is_ok());
}
