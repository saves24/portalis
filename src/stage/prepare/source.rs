use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

use crate::recipe::Recipe;

pub(super) fn source_handle(
    recipe: &Recipe,
    source_path: &Path,
    work_dir: &Path,
) -> Result<(fs::File, String)> {
    use sha2::{Digest, Sha256};
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut input = std::fs::File::open(source_path)
        .with_context(|| format!("opening {}", source_path.display()))?;
    let temp_dir = work_dir;
    let source_size = std::fs::metadata(source_path)
        .map(|meta| meta.len())
        .unwrap_or(0);
    crate::util::ensure_free_space_for(
        temp_dir,
        source_size
            .saturating_add(16 * 1024 * 1024)
            .max(8 * 1024 * 1024),
    )?;
    // Copy and hash the private source copy in one pass.
    let mut source =
        tempfile::tempfile_in(work_dir).with_context(|| "creating a private source copy")?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = input
            .read(&mut buffer)
            .with_context(|| format!("reading {}", source_path.display()))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        source
            .write_all(&buffer[..read])
            .with_context(|| format!("copying {}", source_path.display()))?;
    }
    let source_sha = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    source.seek(SeekFrom::Start(0))?;
    if source_sha != recipe.source.sha256 {
        bail!(
            "source hash mismatch for {}\n  expected {}\n  actual   {}",
            recipe.source.file,
            recipe.source.sha256,
            source_sha
        );
    }
    source.seek(SeekFrom::Start(0))?;
    Ok((source, source_sha))
}
