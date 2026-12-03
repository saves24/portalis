//! Archive and tree handling: reading a package archive, checking symlinks, copying trees.

/// Written into a store directory once its content is final.
pub(crate) const STORE_MARKER: &str = ".portalis-complete";

mod collect;
mod copy;
mod cpio;
mod paths;
mod stream;
mod unpack;

#[cfg(test)]
mod tests;

pub(crate) use crate::util::create_private;
#[cfg(test)]
pub(crate) use crate::util::private_dir;
#[cfg(test)]
pub(crate) use paths::close_absolute_links;
pub(crate) use paths::{close_absolute_links_at, validate_tree_links};
pub(crate) use stream::{decompress_to, decompressor, member_modes};

pub(crate) use collect::{
    collect_dirs, collect_files, digest_of, marker_digest, marker_recipe, marker_text, marker_tree,
    normalised_dir_mode, tree_digest, validate_source_symlinks,
};
pub(crate) use copy::copy_tree;
pub(crate) use cpio::extract_cpio;
pub(crate) use unpack::unpack_archive;

#[cfg(test)]
use stream::{copy_bounded, DeadlineReader};
