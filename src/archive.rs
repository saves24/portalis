//! Archive and tree handling: reading a package archive, checking symlinks, copying trees.

/// Written into a store directory once its content is final.
pub(crate) const STORE_MARKER: &str = ".portalis-complete";
/// Marks a store whose files stay in the store and get no live links.
pub(crate) const STORE_ONLY_MARKER: &str = ".portalis-store-only";

pub(crate) mod budget;
mod collect;
mod copy;
mod cpio;
mod directory;
pub(crate) mod extract;
pub(crate) mod fd;
mod paths;
mod stream;
mod unpack;
mod zip;


pub(crate) use crate::util::create_private;

pub(crate) use paths::{close_absolute_links_at, safe_parts, validate_tree_links};
pub(crate) use stream::{
    decompress_to, decompressor, member_modes, spawn_decompressor, MemberMode,
};
pub(crate) use zip::{is_zip, member_modes as zip_member_modes, unpack as unpack_zip};

pub(crate) use collect::{
    collect_dirs, collect_files, digest_of, marker_digest, marker_recipe, marker_text, marker_tree,
    normalized_dir_mode, tree_digest, validate_source_symlinks,
};
pub(crate) use copy::copy_tree;
pub(crate) use cpio::{
    apply_metadata, extract_cpio, extract_stripped_cpio, host_group_exists, host_user_exists,
    RpmPayloadFile,
};
pub(crate) use directory::create_directory_at;
pub(crate) use unpack::unpack_archive;

