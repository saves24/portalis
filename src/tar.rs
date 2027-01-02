//! Reading and unpacking tar archives without running `tar`.
//!
//! The build unpacks every archive through this module: a decompressor chosen by
//! the first bytes writes the stream, and the members are created here through
//! directory handles that never follow a symlink.

mod cursor;
pub(crate) mod extract;
mod parse;
mod read;
mod types;

pub use extract::extract;
pub(crate) use parse::max_unpacked_bytes;
pub use read::{members, read_member};
pub use types::{Kind, Member};

