use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) fn guest_to_host(
    spec: &crate::runtime::isolation::RootfsSpec,
    guest: &str,
) -> Option<PathBuf> {
    let mut best: Option<(usize, PathBuf)> = None;
    for bind in &spec.binds {
        let target = bind.target.trim_end_matches('/');
        if target.is_empty() {
            continue;
        }
        if guest == target {
            return Some(
                bind.source
                    .join(guest.trim_start_matches(target).trim_start_matches('/')),
            );
        }
        if let Some(rest) = guest
            .strip_prefix(target)
            .and_then(|rest| rest.strip_prefix('/'))
        {
            let len = target.len();
            if best.as_ref().is_none_or(|(best_len, _)| len > *best_len) {
                best = Some((len, bind.source.join(rest)));
            }
        }
    }
    best.map(|(_, path)| path)
}

pub(crate) fn host_to_guest(
    spec: &crate::runtime::isolation::RootfsSpec,
    host: &Path,
) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for bind in &spec.binds {
        let source = fs::canonicalize(&bind.source).unwrap_or_else(|_| bind.source.clone());
        if source == host {
            return Some(bind.target.clone());
        }
        if let Ok(rest) = host.strip_prefix(&source) {
            let len = source.as_os_str().len();
            if best.as_ref().is_none_or(|(best_len, _)| len > *best_len) {
                let target = format!(
                    "{}/{}",
                    bind.target.trim_end_matches('/'),
                    rest.to_string_lossy()
                );
                best = Some((len, target));
            }
        }
    }
    best.map(|(_, target)| target)
}

pub(crate) fn rootfs_from_bwrap_args(
    args: &[String],
    parent: &Path,
) -> Result<crate::runtime::isolation::RootfsSpec> {
    use crate::runtime::isolation::{BindMount, RootfsSpec};
    let mut spec = RootfsSpec {
        parent: parent.to_path_buf(),
        binds: Vec::new(),
        tmpfs: Vec::new(),
        dirs: Vec::new(),
        proc: Vec::new(),
        dev: false,
        symlinks: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => break,
            "--dir" => {
                let value = args.get(i + 1).context("missing --dir value")?;
                spec.dirs.push(value.clone());
                i += 2;
            }
            "--proc" => {
                let value = args.get(i + 1).context("missing --proc value")?;
                spec.proc.push(value.clone());
                i += 2;
            }
            "--dev" => {
                let _ = args.get(i + 1).context("missing --dev value")?;
                spec.dev = true;
                i += 2;
            }
            "--tmpfs" => {
                let value = args.get(i + 1).context("missing --tmpfs value")?;
                if value != "/" && value != "/run" {
                    spec.tmpfs.push((value.clone(), "mode=1777".to_string()));
                }
                i += 2;
            }
            "--ro-bind" | "--bind" => {
                let readonly = args[i] == "--ro-bind";
                let source = args.get(i + 1).context("missing bind source")?;
                let target = args.get(i + 2).context("missing bind target")?;
                if target != "/" {
                    spec.binds.push(BindMount {
                        source: PathBuf::from(source),
                        target: target.clone(),
                        readonly,
                    });
                }
                i += 3;
            }
            "--symlink" => {
                let target = args.get(i + 1).context("missing symlink target")?;
                let destination = args.get(i + 2).context("missing symlink destination")?;
                spec.symlinks.push((destination.clone(), target.clone()));
                i += 3;
            }
            "--setenv" => i += 3,
            "--cap-drop" => i += 2,
            "--chdir" => i += 2,
            "--die-with-parent"
            | "--new-session"
            | "--clearenv"
            | "--unshare-ipc"
            | "--unshare-pid"
            | "--unshare-net"
            | "--unshare-uts"
            | "--unshare-cgroup"
            | "--unshare-cgroup-try"
            | "--unshare-all"
            | "--unshare-user" => i += 1,
            other => bail!("unsupported bwrap rootfs argument in native isolation: {other}"),
        }
    }
    Ok(spec)
}
