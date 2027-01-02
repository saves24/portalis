//! ELF inspection: dependencies, run paths and the edges recorded for a package.

mod header;
mod info;
mod ldconfig;
mod runnable;
mod target;

pub(crate) use header::is_elf;
pub(crate) use info::elf_info;
pub(crate) use ldconfig::{find_ldconfig_library, is_vdso, ldconfig_library_candidates};
pub(crate) use runnable::runnable_elf;
pub(crate) use target::{ensure_compatible_tree, host_machine};

