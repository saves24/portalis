//! /etc candidate source verification.

use anyhow::{bail, Context, Result};

use super::super::EtcCandidate;

pub(super) fn read_source_verified(
    candidate: &EtcCandidate,
    expected_sha256: &str,
) -> Result<Vec<u8>> {
    let bytes = std::fs::read(&candidate.source)
        .with_context(|| format!("reading source {}", candidate.source.display()))?;
    let actual = crate::util::sha256_bytes(&bytes);
    if actual != expected_sha256 {
        bail!(
            "store source {} changed after planning (sha256 {}, expected {})",
            candidate.source.display(),
            actual,
            expected_sha256
        );
    }
    Ok(bytes)
}
