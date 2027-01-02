//! Running a build step: dropping privileges, confining writes, logging the
//! output, and killing the process group when a step overruns.
use anyhow::{bail, Context, Result};
use std::path::Path;

mod limits;
mod run;
pub(crate) mod sandbox;

pub use limits::{jobs, set_jobs};
pub use run::run_logged_as;
pub(crate) use run::BUILD_PATH;

/// Resolves a host helper from a system directory; the final entry must be a
/// root-owned regular file outside Portalis-managed storage.
pub(crate) fn trusted_program(name: &str) -> Option<std::path::PathBuf> {
    let directories = [
        std::path::Path::new("/usr/bin"),
        std::path::Path::new("/bin"),
        std::path::Path::new("/usr/sbin"),
        std::path::Path::new("/sbin"),
    ];
    trusted_program_in(&directories, name)
}

fn trusted_program_in(directories: &[&std::path::Path], name: &str) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    if name.is_empty() || name.contains('/') || name.contains('\0') {
        return None;
    }
    for directory in directories {
        let path = directory.join(name);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file()
            || !crate::util::trusted_owner(meta.uid())
            || meta.mode() & 0o022 != 0
        {
            continue;
        }
        let Ok(canonical) = std::fs::canonicalize(&path) else {
            continue;
        };
        let text = canonical.to_string_lossy();
        if text.starts_with("/portalis/") {
            continue;
        }
        return Some(path);
    }
    None
}

/// Marks this process as the reaper of orphaned descendants.
pub(crate) fn become_subreaper() {
    // Safety: the call sets a flag on this process and touches no memory.
    unsafe {
        libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    }
}

/// Kills every descendant of this process running as `uid`.
pub(crate) fn stop_build_descendants(uid: u32) -> Result<()> {
    let root = std::process::id();
    for _ in 0..40 {
        let found = descendants_running_as(Path::new("/proc"), root, uid)?;
        if found.is_empty() {
            return Ok(());
        }
        for pid in found {
            // Safety: the pid comes from /proc and names a process below this one.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let left = descendants_running_as(Path::new("/proc"), root, uid)?;
    if !left.is_empty() {
        bail!(
            "{} process(es) of the build account are still running; the stage is left alone",
            left.len()
        );
    }
    Ok(())
}

/// Answers which entries of `proc_root` run as `uid` and sit below `root`.
fn descendants_running_as(proc_root: &Path, root: u32, uid: u32) -> Result<Vec<i32>> {
    let mut table: std::collections::HashMap<i32, (i32, u32, bool)> =
        std::collections::HashMap::new();
    for entry in
        std::fs::read_dir(proc_root).with_context(|| format!("reading {}", proc_root.display()))?
    {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", proc_root.display()))
            }
        };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let value = |key: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .map(str::trim)
                .map(str::to_string)
        };
        let owner =
            value("Uid:").and_then(|rest| rest.split_whitespace().next()?.parse::<u32>().ok());
        let parent = value("PPid:").and_then(|rest| rest.parse::<i32>().ok());
        let zombie = value("State:")
            .map(|state| state.starts_with('Z'))
            .unwrap_or(false);
        if let (Some(owner), Some(parent)) = (owner, parent) {
            table.insert(pid, (parent, owner, zombie));
        }
    }
    let mut out = Vec::new();
    for (&pid, &(_, owner, zombie)) in table.iter() {
        if zombie || owner != uid {
            continue;
        }
        let mut parent = table.get(&pid).map(|entry| entry.0).unwrap_or(0);
        for _ in 0..64 {
            if parent == root as i32 {
                out.push(pid);
                break;
            }
            if parent <= 1 {
                break;
            }
            match table.get(&parent) {
                Some(entry) => parent = entry.0,
                None => break,
            }
        }
    }
    Ok(out)
}

