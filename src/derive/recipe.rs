//! Archive import and derived recipe generation.

mod import;
mod layout;
mod scan;
mod text;

pub(crate) use import::for_archive;
pub(crate) use text::raw_elf_recipe_text;

