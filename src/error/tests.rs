use super::*;
use anyhow::Context;

#[test]
fn a_coded_failure_keeps_its_code_through_context() {
    let failure = || -> anyhow::Result<()> {
        Err(Coded::new(Code::RecipeInvalid, "the recipe was rejected").into())
    };
    let error = failure()
        .context("installing hello")
        .expect_err("the failure was swallowed");
    assert_eq!(code_of(&error), Code::RecipeInvalid);
}

#[test]
fn a_message_alone_decides_nothing() {
    let error = anyhow::anyhow!("the recipe text does not matter here");
    assert_eq!(
        code_of(&error),
        Code::Internal,
        "a word in the message was read as a code"
    );
}

#[test]
fn a_failed_system_call_reports_what_callers_act_on() {
    let full = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::ENOSPC));
    assert_eq!(code_of(&full), Code::DiskFull);
    let read_only = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EROFS));
    assert_eq!(code_of(&read_only), Code::ReadOnlyRoot);
    let missing = anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::NotFound));
    assert_eq!(
        code_of(&missing),
        Code::Internal,
        "a bare ENOENT was given a code of its own"
    );
}
