//! Running a command with output capture, deadlines and process-group cleanup.
mod command;
mod logged;
mod program;
mod redact;
mod rewrite;
mod supervision;

pub use logged::run_logged_as;
pub(crate) use program::BUILD_PATH;

