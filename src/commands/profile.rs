//! The profile generation commands: lifecycle management for profile generations.

use crate::paths::Paths;
use crate::util::WriteLock;
use anyhow::Result;

pub(crate) fn generations(paths: &Paths) -> Result<()> {
    let rows = crate::profile::generation_rows(paths)?;
    if rows.is_empty() {
        say!("no profile generations");
        return Ok(());
    }
    for row in rows {
        let marker = if row.current {
            "*"
        } else if row.previous {
            "p"
        } else {
            " "
        };
        match row.created_at {
            Some(created_at) => say!(
                "{} generation {} created {}",
                marker,
                row.number,
                created_at
            ),
            None => say!("{} generation {}", marker, row.number),
        }
    }
    Ok(())
}

pub(crate) fn use_generation(
    paths: &Paths,
    generation: Option<u64>,
    _lock: &WriteLock,
) -> Result<()> {
    match generation {
        Some(generation) => {
            crate::profile::switch_generation(paths, generation, _lock)?;
            say!("using profile generation {generation}");
        }
        None => {
            let target = crate::profile::rollback_generation(paths, _lock)?;
            say!("rolled back profile to generation {target}");
        }
    }
    Ok(())
}

pub(crate) fn wipe(paths: &Paths, keep: usize, _lock: &WriteLock) -> Result<()> {
    let removed = crate::profile::wipe_generations(paths, keep, _lock)?;
    if removed.is_empty() {
        say!("no old profile generations");
    } else {
        let list = removed
            .iter()
            .map(|number| number.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        say!("removed profile generation(s): {list}");
    }
    Ok(())
}

pub(crate) fn repair(paths: &Paths, _lock: &WriteLock, runtime_only: bool) -> Result<()> {
    if runtime_only {
        crate::runtime::backend::ensure_runtime(paths)?;
        say!("runtime prepared");
        return Ok(());
    }
    if !crate::profile::has_current_generation(paths) {
        crate::runtime::backend::ensure_runtime(paths)?;
        say!("no current profile generation; runtime prepared");
        return Ok(());
    }
    let generation = crate::profile::repair_current(paths, _lock)?;
    say!("repaired profile generation {generation}");
    Ok(())
}
