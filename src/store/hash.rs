//! Content hashing for host source files, split out of the CAS module.

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

fn hash_source_file(source: &Path, allow_capability: bool) -> Result<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut input = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(source)
        .with_context(|| format!("opening {}", source.display()))?;
    if !input.metadata()?.is_file() {
        bail!("package source is not a regular file: {}", source.display());
    }
    if allow_capability {
        match crate::file_capability::inspect_open_file(&input) {
            crate::file_capability::FileCapabilityState::Absent
            | crate::file_capability::FileCapabilityState::Present { .. } => {}
            other => bail!(
                "package source {} could not be inspected safely: {}",
                source.display(),
                other.description()
            ),
        }
    } else {
        crate::file_capability::ensure_open_file_absent(&input, source, "package source")?;
    }
    let hash = crate::util::sha256_file_handle(&mut input)
        .with_context(|| format!("hashing {}", source.display()))?;
    Ok(hash)
}

/// Hashes a source file without publishing it into the CAS.
pub(crate) fn hash_verified_source(source: &Path) -> Result<String> {
    hash_source_file(source, false)
}

/// Hashes a host package source whose capability is recorded in the plan.
pub(crate) fn hash_verified_source_allow_capability(source: &Path) -> Result<String> {
    hash_source_file(source, true)
}
