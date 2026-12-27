//! Internal store planning support.

/// Prebuilt package formats a store can be built from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PackageFormat {
    Deb,
    Arch,
    Apk,
    Rpm,
}

impl PackageFormat {
    /// Detects the format of a prebuilt package archive.
    pub(crate) fn detect(archive: &std::path::Path) -> Option<Self> {
        if crate::store::deb::is_deb(archive) {
            Some(Self::Deb)
        } else if crate::store::arch::is_arch(archive) {
            Some(Self::Arch)
        } else if crate::store::apk::is_apk(archive) {
            Some(Self::Apk)
        } else if crate::store::rpm::is_rpm(archive) {
            Some(Self::Rpm)
        } else {
            None
        }
    }

    /// The private copy name used when taking an inspected copy of the archive.
    pub(crate) fn copy_name(self) -> &'static str {
        match self {
            Self::Deb => "package.deb",
            Self::Arch => "package.pkg.tar",
            Self::Apk => "package.apk",
            Self::Rpm => "package.rpm",
        }
    }
}

pub(crate) mod apk;
pub(crate) mod arch;
pub(crate) mod build;
pub(crate) mod cas;
pub(crate) mod clean;
pub(crate) mod command_paths;
pub(crate) mod deb;
pub(crate) mod depends;
pub(crate) mod detect;
pub(crate) mod elf;
pub(crate) mod gc;
pub(crate) mod host;
pub(crate) mod install;
pub(crate) mod layout;
pub(crate) mod lifecycle;
pub(crate) mod list;
pub(crate) mod payload;
pub(crate) mod permissions;
pub(crate) mod plan;
pub(crate) mod remove;
pub(crate) mod root;
pub(crate) mod rpm;
pub(crate) mod runtime_status;
pub(crate) mod source;
pub(crate) mod store_text;
pub(crate) mod switch;
pub(crate) mod verify;
