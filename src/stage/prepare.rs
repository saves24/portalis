//! Stage identification, binary staging and sealing.

mod binary;
mod identify;
mod layout;
mod log;
mod seal;
mod source;

pub(crate) use binary::install_binary;
pub(crate) use identify::identify;
pub(crate) use seal::{seal, SealInputs};
