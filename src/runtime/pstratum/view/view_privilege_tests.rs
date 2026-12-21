use super::ensure_view_privilege;

#[test]
fn non_root_view_is_rejected() {
    let error = ensure_view_privilege(1000).unwrap_err().to_string();
    assert!(error.contains("non-root"), "{error}");
    assert!(error.contains("store view"), "{error}");
    assert!(ensure_view_privilege(0).is_ok());
}
