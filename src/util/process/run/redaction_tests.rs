use super::{redact_arg, redact_args};

#[test]
fn credential_arguments_are_redacted() {
    assert_eq!(redact_arg("--token=abc"), "--token=<redacted>");
    assert_eq!(redact_arg("--api-key=abc"), "--api-key=<redacted>");
    assert_eq!(redact_arg("--prefix=/usr"), "--prefix=/usr");
    assert_eq!(
        redact_args(&["--password".into(), "hunter2".into(), "--quiet".into()]),
        vec!["--password", "<redacted>", "--quiet"]
    );
    assert_eq!(
        redact_arg("https://user:pass@example.test/file"),
        "https://<redacted>@example.test/file"
    );
}
