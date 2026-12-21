use super::*;

#[test]
fn stamps_keep_their_shapes() {
    let date_time = date_time();
    assert_eq!(date_time.len(), 19, "{date_time}");
    assert!(date_time.as_bytes()[4] == b'-' && date_time.as_bytes()[10] == b' ');
    let compact = compact();
    assert_eq!(compact.len(), 15, "{compact}");
    assert!(compact.as_bytes()[8] == b'-');
}
