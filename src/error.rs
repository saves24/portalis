//! The codes the JSON stream reports, and the errors that carry them.

use anyhow::Error;
use std::fmt;

/// What went wrong, in the vocabulary callers of the event stream know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    ShaMismatch,
    ReadOnlyRoot,
    LockTimeout,
    DiskFull,
    RecipeInvalid,
    ConflictUnmanaged,
    InputMissing,
    RecoveryBlocked,
    Internal,
}

impl Code {
    /// The name a caller reads in the `code` field.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ShaMismatch => "SHA_MISMATCH",
            Self::ReadOnlyRoot => "READ_ONLY_ROOT",
            Self::LockTimeout => "LOCK_TIMEOUT",
            Self::DiskFull => "DISK_FULL",
            Self::RecipeInvalid => "RECIPE_INVALID",
            Self::ConflictUnmanaged => "CONFLICT_UNMANAGED",
            Self::InputMissing => "INPUT_MISSING",
            Self::RecoveryBlocked => "RECOVERY_BLOCKED",
            Self::Internal => "INTERNAL",
        }
    }
}

/// An error that knows its code.
#[derive(Debug)]
pub struct Coded {
    code: Code,
    detail: String,
}

impl Coded {
    pub fn new(code: Code, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    pub fn code(&self) -> Code {
        self.code
    }
}

impl fmt::Display for Coded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for Coded {}

/// The code of a failure: the first coded error in the chain wins, then the
/// kind of the first failed system call, and anything else is internal.
pub fn code_of(error: &Error) -> Code {
    for cause in error.chain() {
        if let Some(coded) = cause.downcast_ref::<Coded>() {
            return coded.code();
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            if let Some(code) = from_errno(io) {
                return code;
            }
        }
    }
    Code::Internal
}

/// The code of a failed system call, for the ones callers act on.
fn from_errno(error: &std::io::Error) -> Option<Code> {
    match error.raw_os_error() {
        Some(libc::ENOSPC) => Some(Code::DiskFull),
        Some(libc::EROFS) => Some(Code::ReadOnlyRoot),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
