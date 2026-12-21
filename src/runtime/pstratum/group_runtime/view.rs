//! Group runtime filesystem view: pinned member roots, merged read-only
//! overlays and the group-scoped writable /var.

use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::protocol::{runtime_dir, APPGROUPS_ROOT};

pub(crate) const MERGED_DIRS: [&str; 8] =
    ["etc", "usr", "lib", "lib64", "bin", "sbin", "opt", "srv"];

#[derive(Debug, Default)]
pub(crate) struct ViewMounts {
    pub(crate) dirs: Vec<String>,
    pub(crate) var: bool,
    pub(crate) var_work: Option<PathBuf>,
}

fn mount_overlay_readonly(target: &str, lowerdirs: &str) -> Result<()> {
    let options =
        CString::new(format!("lowerdir={lowerdirs}")).context("building overlay options")?;
    let source = CString::new("overlay").unwrap();
    let target_c = CString::new(target).context("overlay target")?;
    let fstype = CString::new("overlay").unwrap();
    if unsafe {
        libc::mount(
            source.as_ptr(),
            target_c.as_ptr(),
            fstype.as_ptr(),
            libc::MS_RDONLY,
            options.as_ptr().cast(),
        )
    } != 0
    {
        bail!(
            "mounting group view overlay at {target}: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

fn mount_group_var(group_var: &Path, workdir: &Path, lowerdirs: &str) -> Result<()> {
    let options = CString::new(format!(
        "lowerdir={lowerdirs},upperdir={},workdir={}",
        group_var.display(),
        workdir.display()
    ))
    .context("building group /var overlay options")?;
    let source = CString::new("overlay").unwrap();
    let target = CString::new("/var").unwrap();
    let fstype = CString::new("overlay").unwrap();
    if unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            0,
            options.as_ptr().cast(),
        )
    } != 0
    {
        bail!(
            "mounting group /var overlay: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

fn bind_root(root: &Path, pin: &Path) -> Result<()> {
    fs::create_dir_all(pin).with_context(|| format!("creating {}", pin.display()))?;
    let source = CString::new(root.to_str().context("root path is not UTF-8")?).unwrap();
    let target = CString::new(pin.to_str().context("pin path is not UTF-8")?).unwrap();
    if unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REC,
            std::ptr::null(),
        )
    } != 0
    {
        bail!(
            "bind mounting {} at {}: {}",
            root.display(),
            pin.display(),
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Pins member roots (so later store archiving does not disturb the
/// running view) and builds merged overlays plus the group /var.
pub(crate) fn mount_group_view(group: &str, roots: &[PathBuf]) -> Result<ViewMounts> {
    let base = runtime_dir(group);
    let pins_dir = base.join("roots");
    fs::create_dir_all(&pins_dir)?;
    fs::set_permissions(&pins_dir, fs::Permissions::from_mode(0o700))?;
    let mut pins = Vec::new();
    let mut mounts = ViewMounts::default();
    let result = (|| -> Result<()> {
        for (index, root) in roots.iter().enumerate() {
            let pin = pins_dir.join(index.to_string());
            bind_root(root, &pin)?;
            pins.push(pin);
        }
        for dir in MERGED_DIRS {
            let mut lowers: Vec<String> = Vec::new();
            for pin in &pins {
                let candidate = pin.join(dir);
                if is_real_dir(&candidate) {
                    lowers.push(candidate.to_string_lossy().to_string());
                }
            }
            if lowers.is_empty() {
                // no member provides this directory: keep the host directory untouched
                continue;
            }
            let host = Path::new("/").join(dir);
            if is_real_dir(&host) {
                lowers.push(host.to_string_lossy().to_string());
            }
            mount_overlay_readonly(&format!("/{dir}"), &lowers.join(":"))?;
            mounts.dirs.push(dir.to_string());
        }
        let group_var = PathBuf::from(APPGROUPS_ROOT).join(group).join("var");
        if is_real_dir(&group_var) {
            let mut lowers: Vec<String> = Vec::new();
            for pin in &pins {
                let candidate = pin.join("var");
                if is_real_dir(&candidate) {
                    lowers.push(candidate.to_string_lossy().to_string());
                }
            }
            if is_real_dir(Path::new("/var")) {
                lowers.push("/var".into());
            }
            let workdir = PathBuf::from(APPGROUPS_ROOT)
                .join(group)
                .join(format!(".var-work-{}", std::process::id()));
            let _ = fs::remove_dir_all(&workdir);
            fs::create_dir_all(&workdir)?;
            mounts.var_work = Some(workdir.clone());
            mount_group_var(&group_var, &workdir, &lowers.join(":"))?;
            mounts.var = true;
        }
        Ok(())
    })();
    if let Err(error) = result {
        unmount_group_view(&mounts);
        return Err(error);
    }
    Ok(mounts)
}

/// Detaches only this namespace's view mounts; never touches group data.
pub(crate) fn unmount_group_view(mounts: &ViewMounts) {
    if mounts.var {
        let target = CString::new("/var").unwrap();
        unsafe {
            libc::umount2(target.as_ptr(), libc::MNT_DETACH);
        }
    }
    for dir in &mounts.dirs {
        let target = CString::new(format!("/{dir}")).unwrap();
        unsafe {
            libc::umount2(target.as_ptr(), libc::MNT_DETACH);
        }
    }
    if let Some(workdir) = &mounts.var_work {
        let _ = fs::remove_dir_all(workdir);
    }
}

#[cfg(test)]
mod tests;
