//! Store layout, manifest records and selector helpers.

mod entries;
mod indexing;
mod manifest;
mod store_paths;
mod types;

pub(crate) use entries::{ensure_store_parent, list_active_entries, list_entries};

pub(crate) use indexing::{
    active_id, directory, find_selector, list_entries_strict, named_entries, provides_entries,
    root, store_manifest_problems,
};

pub(crate) use manifest::{read_manifest_file, write_manifest_file};

pub(crate) use store_paths::fingerprinted_store_id;

pub(crate) use store_paths::{active_store_path, directory_name, launcher_commands, stores};

pub(crate) use types::{
    is_valid_manifest_store_id, is_valid_removal_id, printable, selector, short_id, Manifest,
    StoreEntry, StoreId,
};

