//! Generation retention, and the anchor that names the last good generation.

use crate::paths::Paths;
use anyhow::{Context, Result};
use std::io::Write;

/// Generation ids referenced by the last-good anchor.
pub(super) fn protected_generations(paths: &Paths) -> Result<Vec<i64>> {
    let path = paths.last_good();
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    let doc: serde_json::Value =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    let generation = doc
        .get("generation")
        .and_then(|value| value.as_i64())
        .ok_or_else(|| anyhow::anyhow!("{} names no generation", path.display()))?;
    Ok(vec![generation])
}

/// `[maintenance] retain_generations`, default five.
const DEFAULT_RETAIN_GENERATIONS: usize = 5;

pub(super) fn generations_to_keep(paths: &Paths) -> usize {
    let file = paths.config_file();
    match std::fs::read_to_string(&file) {
        Ok(text) => match crate::util::Conf::parse(&text) {
            Ok(conf) => conf
                .get("maintenance.retain_generations")
                .and_then(|value| value.parse::<usize>().ok())
                .map(|value| value.clamp(1, 1000))
                .unwrap_or(DEFAULT_RETAIN_GENERATIONS),
            Err(error) => {
                crate::util::warn(format_args!(
                    "cannot parse {}: {error}; keeping {DEFAULT_RETAIN_GENERATIONS} generations",
                    file.display()
                ));
                DEFAULT_RETAIN_GENERATIONS
            }
        },
        Err(_) => DEFAULT_RETAIN_GENERATIONS,
    }
}

/// Prunes generations after a write, keeping the last-good anchor.
pub(super) fn prune_after_write(db: &crate::db::Db, paths: &Paths) {
    let keep = generations_to_keep(paths);
    match protected_generations(paths) {
        Ok(protected) => {
            if let Err(error) = db.prune_generations(keep, &protected) {
                crate::util::warn(format_args!("old generations were not pruned: {error:#}"));
            }
        }
        Err(error) => crate::util::warn(format_args!(
            "the last-good generation was not readable, so old generations were not pruned: {error:#}"
        )),
    }
}

pub(super) fn write_anchor(paths: &Paths, generation: i64) -> Result<()> {
    let doc = serde_json::json!({
        "generation": generation,
    });
    let bytes = serde_json::to_vec_pretty(&doc)?;
    let path = paths.last_good();
    let sequence = ANCHOR_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temporary = path.with_file_name(format!(".last-good-{}-{sequence}", std::process::id()));
    let result = (|| -> Result<()> {
        let mut file = crate::util::create_private(&temporary)?;
        file.write_all(&bytes)
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("flushing {}", temporary.display()))?;
        drop(file);
        std::fs::rename(&temporary, &path).with_context(|| format!("moving {}", path.display()))?;
        crate::util::sync_dir(&paths.state_dir())?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

static ANCHOR_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
