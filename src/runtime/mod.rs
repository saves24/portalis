//! Runtime backend selection and the structured pwrap launcher protocol.
//!
//! The pwrap binary is a separate crate rooted at `src/runtime/pwrap/mod.rs`.
//! It includes `src/runtime/protocol.rs` directly and does not compile this
//! binary-only module tree.

pub(crate) mod backend;
pub(crate) mod protocol;
