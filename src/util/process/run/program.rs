//! Resolving build helpers on the trusted search path.

use anyhow::{bail, Context, Result};
use std::path::Path;

/// The search path a build step gets.
pub(crate) const BUILD_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Resolves a bare program name against the search path the child receives.
pub(super) fn resolve_program(program: &str) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    let allow_untrusted = false;
    fn trusted_directory_chain(path: &Path) -> Result<()> {
        let mut current = path.parent();
        while let Some(directory) = current {
            if directory == Path::new("/") {
                break;
            }
            let meta = std::fs::metadata(directory)
                .with_context(|| format!("reading the directory {}", directory.display()))?;
            if !crate::util::trusted_owner(meta.uid()) || meta.mode() & 0o022 != 0 {
                bail!(
                    "refusing to run a build helper from {}: {} is writable by another account",
                    path.display(),
                    directory.display()
                );
            }
            current = directory.parent();
        }
        Ok(())
    }
    if program.contains('/') {
        return Ok(program.to_string());
    }
    for directory in BUILD_PATH.split(':') {
        let candidate = Path::new(directory).join(program);
        let Ok(meta) = std::fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if !allow_untrusted && (!crate::util::trusted_owner(meta.uid()) || meta.mode() & 0o022 != 0)
        {
            bail!(
                "refusing to run {program} from {}: it is not a root-owned, non-writable file",
                candidate.display()
            );
        }
        if !allow_untrusted {
            trusted_directory_chain(&candidate)?;
            let canonical = std::fs::canonicalize(&candidate)
                .with_context(|| format!("resolving {}", candidate.display()))?;
            let resolved = std::fs::metadata(&canonical)
                .with_context(|| format!("reading {}", canonical.display()))?;
            if !crate::util::trusted_owner(resolved.uid()) || resolved.mode() & 0o022 != 0 {
                bail!(
                    "refusing to run {program} from {}: resolved target is not owned by root or the current account, or is writable by another account",
                    canonical.display()
                );
            }
            trusted_directory_chain(&canonical)?;
            return Ok(canonical.to_string_lossy().into_owned());
        }
        return Ok(candidate.to_string_lossy().into_owned());
    }
    // Let the spawn report a missing tool with its own error.
    Ok(program.to_string())
}
