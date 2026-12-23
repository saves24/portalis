//! The host entry point: renders the pstratum launcher.

use crate::paths::Paths;
use anyhow::{bail, Context, Result};
use std::path::Path;

use crate::runtime::backend::{self, LaunchSpec, RuntimeSelection};
use crate::runtime::protocol::{PstratumConfig, PROTOCOL as PSTRATUM_PROTOCOL};

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Blocks direct execution of a launcher that points into the archive tree.
const ARCHIVED_GUARD: &str = "case \"$root\" in */portalis/archive/stores/*) echo \"moirse: store is archived; switch to it before running\" >&2; exit 126 ;; esac\n";

fn validate_root_layout(root: &Path) -> Result<()> {
    for dir in ["usr", "etc", "opt", "srv", "var", "home", "root", "boot"] {
        let path = root.join(dir);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!("store root has a symlinked /{dir}")
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting store root /{dir}"))
            }
        }
    }
    Ok(())
}

pub(crate) fn runtime_available(paths: &Paths) -> bool {
    backend::available_for(paths)
}

fn pstratum_config(root: &Path, target: &str) -> PstratumConfig {
    PstratumConfig {
        protocol: PSTRATUM_PROTOCOL,
        root: root.to_string_lossy().to_string(),
        target: target.to_string(),
    }
}

fn pstratum_script(
    runtime: &RuntimeSelection,
    store: &str,
    pkg: &str,
    root: &Path,
    target: &str,
) -> Result<String> {
    if !target.starts_with('/') {
        bail!("entry target must be absolute: {target}");
    }
    let pstratum = runtime.path.to_string_lossy().to_string();
    let root_text = root.to_string_lossy().to_string();
    for value in [root_text.as_str(), pstratum.as_str(), target, pkg, store] {
        if value.contains('\n') || value.contains('\r') || value.contains('\0') {
            bail!("a launcher value contains a line break or NUL byte");
        }
    }
    validate_root_layout(root)?;
    let config = pstratum_config(root, target);
    let json = serde_json::to_string_pretty(&config)
        .context("serializing the pstratum launcher configuration")?;
    if json.lines().any(|line| line == "PORTALIS_PSTRATUM_CONFIG") {
        bail!("the pstratum configuration contains the heredoc terminator");
    }
    let root_export = match runtime.root_override.as_ref() {
        Some(root) => {
            let text = root.to_string_lossy().to_string();
            if text.contains('\n') || text.contains('\r') || text.contains('\0') {
                bail!("a pstratum root override contains a line break or NUL byte");
            }
            format!("export PORTALIS_ROOT={}\n", shell_quote(&text))
        }
        None => String::new(),
    };
    Ok(format!(
        "#!/bin/sh\n# moirse launcher for {pkg} in store {store}; reinstall to refresh\n# portalis-store-id={store}\n# runtime=pstratum ({})\n# pstratum reads one structured config from fd 3\nset -eu\n\
         root={root}\npstratum={pstratum}\ntarget={target}\n{root_export}{archived}\nexec 3<<'PORTALIS_PSTRATUM_CONFIG'\n{json}\nPORTALIS_PSTRATUM_CONFIG\nexec \"$pstratum\" /dev/fd/3 -- \"$target\" \"$@\"\n",
        runtime.version_text(),
        root = shell_quote(&root_text),
        pstratum = shell_quote(&pstratum),
        target = shell_quote(target),
        root_export = root_export,
        archived = ARCHIVED_GUARD,
    ))
}

pub(crate) fn render_selected(runtime: &RuntimeSelection, spec: &LaunchSpec<'_>) -> Result<String> {
    pstratum_script(runtime, spec.store, spec.pkg, spec.root, spec.target)
}

/// The launcher script for one entry point using an already selected runtime.
pub(crate) fn render_with_runtime(
    runtime: &RuntimeSelection,
    store: &str,
    pkg: &str,
    root: &Path,
    target: &str,
) -> Result<String> {
    if !target.starts_with('/') {
        bail!("entry target must be absolute: {target}");
    }
    pstratum_script(runtime, store, pkg, root, target)
}

/// The launcher script for one entry point.
pub(crate) fn script(
    paths: &Paths,
    store: &str,
    pkg: &str,
    root: &Path,
    target: &str,
) -> Result<String> {
    if !target.starts_with('/') {
        bail!("entry target must be absolute: {target}");
    }
    let runtime = backend::select_for(paths)?
        .ok_or_else(|| anyhow::anyhow!("no store runtime is available; install pstratum"))?;
    let spec = LaunchSpec {
        store,
        pkg,
        root,
        target,
    };
    render_selected(&runtime, &spec)
}

#[cfg(test)]
mod tests;
