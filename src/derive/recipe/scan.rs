use anyhow::{Context, Result};
use std::path::Path;

use super::super::naming::{marker_rank, one_line, source_marker};
use super::layout::looks_like_prebuilt;

pub(super) struct ArchiveScan {
    pub(super) setuid: Vec<String>,
    pub(super) setgid: Vec<String>,
    pub(super) source_like: Option<String>,
    pub(super) prebuilt_like: bool,
    pub(super) release_bundle: bool,
}

pub(super) fn privileged_modes(payload: &Path, creds: Option<(u32, u32)>) -> Result<ArchiveScan> {
    let mut file =
        std::fs::File::open(payload).with_context(|| format!("opening {}", payload.display()))?;
    let mut setuid = Vec::new();
    let mut setgid = Vec::new();
    let mut source_like: Option<String> = None;
    let mut release_bundle = [false; 3];
    let members = crate::archive::member_modes(&mut file, creds)?;
    let prebuilt_like = looks_like_prebuilt(&members);
    for member in members {
        let relative = member
            .path
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        match relative.as_str() {
            "portalis" => release_bundle[0] = true,
            "install.sh" => release_bundle[1] = true,
            "LICENSE" => release_bundle[2] = true,
            _ => {}
        }
        if let Some(marker) = source_marker(&relative) {
            let replace = source_like
                .as_deref()
                .map(|current| marker_rank(marker) > marker_rank(current))
                .unwrap_or(true);
            if replace {
                source_like = Some(marker.to_string());
            }
        }
        let privileged = member.mode & 0o6000 != 0;
        if privileged {
            one_line("a privileged path", &relative)?;
            if relative.contains('#') || relative.contains('"') || relative.contains('\'') {
                return Err(anyhow::anyhow!(
                    "{relative} carries a character a recipe cannot express"
                ));
            }
        }
        if member.mode & 0o4000 != 0 {
            if relative.contains(',') {
                return Err(anyhow::anyhow!(
                    "{relative} carries a comma, which install.setuid cannot express"
                ));
            }
            setuid.push(relative.clone());
        }
        if member.mode & 0o2000 != 0 {
            // the group the archive names, not root: a setgid program runs with
            // the group it was built for (tty, shadow, crontab)
            if relative.contains(':') || relative.contains(',') || relative.contains('#') {
                return Err(anyhow::anyhow!(
                    "{relative} carries setgid but its name contains a recipe separator"
                ));
            }
            let group = match member.gname {
                Some(name) if crate::recipe::usable_group_name(&name) => name,
                Some(name) => {
                    return Err(anyhow::anyhow!(
                        "{relative} carries setgid but its header names the group {name}, which install.setgid cannot carry"
                    ));
                }
                None => member.gid.map(|gid| gid.to_string()).ok_or_else(|| {
                    anyhow::anyhow!(
                        "{relative} carries setgid but its header names no group this recipe can use"
                    )
                })
                .inspect(|gid| {
                    crate::util::note(&format!(
                        "note: {relative} carries setgid but its header names no group; recording gid {gid}"
                    ));
                })?,
            };
            setgid.push(format!("{relative}:{group}"));
        }
    }
    Ok(ArchiveScan {
        setuid,
        setgid,
        source_like,
        prebuilt_like,
        release_bundle: release_bundle.iter().all(|found| *found),
    })
}
