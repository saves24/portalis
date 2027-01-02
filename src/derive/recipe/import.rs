use anyhow::{Context, Result};
use std::path::Path;

use super::super::deb::deb_control;
use super::super::naming::{
    one_line, split_deb_name, split_name, strip_platform_suffix, suffix_of,
};
use super::super::{Derived, TempGuard};
use super::scan::privileged_modes;
use super::text::{derived_recipe, origin_text, record_privileged};
use crate::distro::deb::{ar_member, DATA_MEMBERS};

impl Derived {
    /// Releases the temporary payload after resolve has decided not to use it.
    pub(crate) fn discard(self) {
        if self.temporary {
            let _ = std::fs::remove_file(&self.payload);
        }
        let _ = std::fs::remove_dir_all(&self.work);
    }
}

pub(crate) fn for_archive(archive: &Path) -> Result<Derived> {
    let file_name = archive
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} has no file name", archive.display()))?
        .to_string_lossy()
        .to_string();
    one_line("the file name", &file_name)?;
    let suffix = suffix_of(&file_name).ok_or_else(|| {
        anyhow::anyhow!(
            "{file_name} is not something this can import; use a tar archive, ZIP, or a .deb \
             (an rpm or .run package has to be converted to a tar first)"
        )
    })?;
    let stem = file_name.trim_end_matches(suffix);
    // every temporary file made below is registered here before it exists
    let work = crate::util::private_dir()?;
    let creds = crate::stage::unpack_user();
    let mut cleanup = TempGuard::default();
    cleanup.keep_dir(work.clone());
    let (mut payload, from_member, control) = if suffix == ".deb" {
        let control = deb_control(archive, &work)?;
        let (payload, _) = ar_member(archive, &DATA_MEMBERS, &work)?
            .ok_or_else(|| anyhow::anyhow!("{} holds no data.tar member", archive.display()))?;
        cleanup.keep(payload.clone());
        (payload, true, control)
    } else {
        (archive.to_path_buf(), false, None)
    };
    // One decompression serves both the mode scan and the unpack: the payload
    // is expanded once into a plain tar, which both read.
    let mut temporary = from_member;
    let expanded = work.join(format!("{file_name}.tar"));
    {
        let mut file = std::fs::File::open(&payload)
            .with_context(|| format!("opening {}", payload.display()))?;
        if crate::archive::decompress_to(&mut file, &expanded, creds)? {
            if from_member {
                cleanup.keep(payload.clone());
            }
            payload = expanded;
            temporary = true;
        }
    }
    let parsed = control
        .as_ref()
        .map(|control| (control.name.clone(), control.version.clone()))
        .or_else(|| {
            if suffix == ".deb" {
                split_deb_name(stem)
            } else {
                split_name(strip_platform_suffix(stem)).or_else(|| split_name(stem))
            }
        });
    // the caller takes over the payload on success; anything registered in the
    // guard goes when this returns early
    let scan = privileged_modes(&payload, creds)?;
    if scan.release_bundle {
        return Err(anyhow::anyhow!(
            "this looks like the Portalis release bundle, not a package archive;\n  \
             run install.sh to install Portalis"
        ));
    }
    let (name, version) = match parsed {
        Some(pair) => pair,
        None if scan.source_like.is_some() => {
            let name = super::super::naming::source_name(stem).ok_or_else(|| {
                anyhow::anyhow!(
                    "cannot read a package name from {file_name}; rename it to <name>.tar.zst, <name>.zip, or <name>-<version>.tar.gz"
                )
            })?;
            (name, "0".to_string())
        }
        None => {
            return Err(anyhow::anyhow!(
                "cannot read a package name and version from {file_name};\n  \
                 rename it to <name>-<version>-<arch>.tar.zst or <name>_<version>_<arch>.deb \
                 (for example thing-1.2.0-x86_64.tar.zst)"
            ));
        }
    };
    record_privileged(&file_name, &scan.setuid, &scan.setgid);
    let sha = crate::util::sha256_file(&payload)
        .with_context(|| format!("hashing {}", payload.display()))?;
    let origin = origin_text(archive, &file_name, &payload, &sha, temporary)?;
    let recipe = derived_recipe(
        &name,
        &version,
        &origin,
        &file_name,
        &sha,
        &scan.setuid,
        &scan.setgid,
    )?;
    let deb_maintainer_scripts = control
        .map(|control| control.maintainer_scripts)
        .unwrap_or_default();
    cleanup.disarm();
    Ok(Derived {
        recipe,
        payload,
        temporary,
        work,
        source_like: scan.source_like,
        prebuilt_like: scan.prebuilt_like,
        deb_maintainer_scripts,
    })
}
