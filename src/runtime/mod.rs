//! Runtime backend selection and the structured pstratum launcher protocol.
//!
//! The pstratum binary is a separate crate rooted at `src/runtime/pstratum/mod.rs`.
//! It includes `src/runtime/protocol.rs` directly and does not compile this
//! binary-only module tree.

pub(crate) mod backend;
pub(crate) mod isolation;
pub(crate) mod protocol;
