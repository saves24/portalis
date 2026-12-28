use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

use crate::lsm;
use crate::paths::Paths;

use super::{HostLinkSnapshot, HostLinkState};
use crate::profile::model::profile_name;

pub(super) fn label_selinux_entries(
    matchpathcon: &Path,
    chcon: &Path,
    kind: &str,
    entries: &mut Vec<(PathBuf, String)>,
) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    entries.dedup_by(|left, right| left.0 == right.0 && left.1 == right.1);
    let mut contexts: std::collections::BTreeMap<String, Vec<PathBuf>> =
        std::collections::BTreeMap::new();
    for chunk in entries.chunks(128) {
        let mut command = std::process::Command::new(matchpathcon);
        command.arg("-n").arg("-m").arg(kind);
        for (_, logical) in chunk {
            command.arg(logical);
        }
        let output = command.output().map_err(|error| {
            anyhow::anyhow!(
                "running matchpathcon: {}",
                crate::lsm::explain_failure("running matchpathcon", &error)
            )
        })?;
        if !output.status.success() {
            bail!(
                "matchpathcon failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let lines: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect();
        if lines.len() != chunk.len() {
            bail!(
                "matchpathcon returned {} context(s) for {} path(s)",
                lines.len(),
                chunk.len()
            );
        }
        for ((target, _), context) in chunk.iter().zip(lines) {
            if !context.contains(':') {
                continue;
            }
            contexts.entry(context).or_default().push(target.clone());
        }
    }
    for (context, paths) in contexts {
        for chunk in paths.chunks(256) {
            let mut command = std::process::Command::new(chcon);
            command.arg(&context).args(chunk);
            let output = command.output().map_err(|error| {
                anyhow::anyhow!(
                    "running chcon: {}",
                    crate::lsm::explain_failure("running chcon", &error)
                )
            })?;
            if !output.status.success() {
                bail!(
                    "chcon failed for {} path(s) with context {}: {}",
                    chunk.len(),
                    context,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn sync_selinux_labels(paths: &Paths, snapshot: &HostLinkSnapshot) -> Result<()> {
    if paths.root != Path::new("/") || paths.is_user() {
        return Ok(());
    }
    let selinux_state = lsm::current().selinux;
    if !matches!(
        selinux_state,
        lsm::SelinuxState::Enforcing | lsm::SelinuxState::Permissive
    ) {
        if selinux_state != lsm::SelinuxState::Disabled {
            crate::util::warn(format_args!(
                "SELinux state is {}; skipping file label sync",
                selinux_state.as_str()
            ));
        }
        return Ok(());
    }
    if snapshot.selinux_files.is_empty() && snapshot.selinux_dirs.is_empty() {
        return Ok(());
    }
    let Some(matchpathcon) = crate::util::trusted_program("matchpathcon") else {
        crate::util::warn(format_args!(
            "cannot find a trusted matchpathcon; skipping SELinux label sync"
        ));
        return Ok(());
    };
    let Some(chcon) = crate::util::trusted_program("chcon") else {
        crate::util::warn(format_args!(
            "cannot find a trusted chcon; skipping SELinux label sync"
        ));
        return Ok(());
    };

    let mut files = snapshot.selinux_files.clone();
    let mut dirs = snapshot.selinux_dirs.clone();

    label_selinux_entries(&matchpathcon, &chcon, "file", &mut files)?;
    label_selinux_entries(&matchpathcon, &chcon, "dir", &mut dirs)?;
    Ok(())
}

pub(crate) fn recorded_selinux_modules(paths: &Paths) -> Result<BTreeSet<String>> {
    let state = super::read_state(paths, &profile_name(paths))?;
    Ok(state.selinux_modules)
}

pub(crate) fn set_selinux_modules(paths: &Paths, modules: BTreeSet<String>) -> Result<()> {
    let name = profile_name(paths);
    let mut state: HostLinkState = super::read_state(paths, &name)?;
    if state.selinux_modules == modules {
        return Ok(());
    }
    state.selinux_modules = modules;
    super::write_state(paths, &name, &state)
}
