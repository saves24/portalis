//! Argument parsing, config reading and link resolution.

use super::{protocol::PstratumConfig, CONFIG_FD, MAX_CONFIG};
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Component, Path, PathBuf};

pub(crate) fn parse_arguments(args: &[String]) -> Result<(String, String, Vec<String>)> {
    let separator = args
        .iter()
        .position(|value| value == "--")
        .ok_or_else(|| anyhow::anyhow!("usage: pstratum CONFIG -- TARGET [ARG...]"))?;
    if separator != 1 {
        bail!("pstratum accepts exactly one configuration path before --");
    }
    let target = args
        .get(separator + 1)
        .ok_or_else(|| anyhow::anyhow!("pstratum requires a target after --"))?;
    Ok((
        args[0].clone(),
        target.clone(),
        args[separator + 2..].to_vec(),
    ))
}

pub(crate) fn read_config(path: &str) -> Result<PstratumConfig> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    if path != CONFIG_FD {
        let metadata = fs::metadata(path).with_context(|| format!("reading {path}"))?;
        if !metadata.file_type().is_file() {
            bail!("pstratum configuration is not a regular file: {path}");
        }
        if metadata.len() > MAX_CONFIG {
            bail!("pstratum configuration is larger than {MAX_CONFIG} bytes");
        }
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(if path == CONFIG_FD {
            libc::O_CLOEXEC
        } else {
            libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK
        })
        .open(path)
        .with_context(|| format!("reading {path}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {path}"))?;
    if bytes.len() as u64 > MAX_CONFIG {
        bail!("pstratum configuration is larger than {MAX_CONFIG} bytes");
    }
    let text = String::from_utf8(bytes).context("pstratum configuration is not UTF-8")?;
    let config: PstratumConfig =
        serde_json::from_str(&text).context("parsing the pstratum configuration")?;
    Ok(config)
}

pub(crate) fn resolve_link(root: &Path, path: &Path) -> Result<PathBuf> {
    use std::collections::VecDeque;
    use std::ffi::OsString;

    enum Part {
        Name(OsString),
        Parent,
    }

    fn parts(path: &Path) -> Result<VecDeque<Part>> {
        let mut parts = VecDeque::new();
        for component in path.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(name) => parts.push_back(Part::Name(name.to_os_string())),
                Component::ParentDir => parts.push_back(Part::Parent),
                Component::Prefix(_) => bail!("invalid symlink component in {}", path.display()),
            }
        }
        Ok(parts)
    }

    let relative = path
        .strip_prefix(root)
        .with_context(|| format!("resolving pstratum path {}", path.display()))?;
    let mut pending = parts(relative)?;
    let mut resolved: Vec<OsString> = Vec::new();
    let mut expansions = 0usize;
    while let Some(part) = pending.pop_front() {
        match part {
            Part::Parent => {
                if resolved.pop().is_none() {
                    bail!(
                        "refusing a pstratum path that escapes through a symlink: {}",
                        path.display()
                    );
                }
            }
            Part::Name(name) => {
                resolved.push(name);
                let candidate = resolved
                    .iter()
                    .fold(root.to_path_buf(), |path, part| path.join(part));
                let metadata = std::fs::symlink_metadata(&candidate)
                    .with_context(|| format!("reading pstratum path {}", candidate.display()))?;
                if !metadata.file_type().is_symlink() {
                    continue;
                }
                expansions += 1;
                if expansions > 40 {
                    bail!("too many symbolic links while resolving {}", path.display());
                }
                let link = std::fs::read_link(&candidate)
                    .with_context(|| format!("reading symlink {}", candidate.display()))?;
                if link.is_absolute() {
                    resolved.clear();
                } else {
                    resolved.pop();
                }
                let link_parts = parts(&link)?;
                for part in link_parts.into_iter().rev() {
                    pending.push_front(part);
                }
            }
        }
    }
    let resolved = resolved
        .iter()
        .fold(root.to_path_buf(), |path, part| path.join(part));
    if !resolved.starts_with(root) {
        bail!(
            "refusing a pstratum path that escapes through a symlink: {}",
            path.display()
        );
    }
    Ok(resolved)
}
