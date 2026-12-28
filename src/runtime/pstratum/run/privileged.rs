use crate::store_manifest;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

pub(crate) fn validate_privileged_interpreter(interpreter: &str) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;
    let path = Path::new(interpreter);
    if !path.is_absolute() {
        bail!(
            "refusing privileged target with non-system ELF interpreter: {}",
            interpreter
        );
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        bail!(
            "refusing privileged target with non-system ELF interpreter: {}",
            interpreter
        );
    }
    let text = path.to_string_lossy();
    if !(text.starts_with("/lib/")
        || text.starts_with("/lib64/")
        || text.starts_with("/usr/lib/")
        || text.starts_with("/usr/lib64/"))
    {
        bail!(
            "refusing privileged target with non-system ELF interpreter: {}",
            interpreter
        );
    }
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("host ELF interpreter is missing: {interpreter}"))?;
    let canonical_text = canonical.to_string_lossy();
    if !(canonical_text.starts_with("/lib/")
        || canonical_text.starts_with("/lib64/")
        || canonical_text.starts_with("/usr/lib/")
        || canonical_text.starts_with("/usr/lib64/"))
    {
        bail!(
            "refusing privileged target with non-system ELF interpreter: {}",
            interpreter
        );
    }
    let metadata = fs::metadata(&canonical)
        .with_context(|| format!("host ELF interpreter is missing: {interpreter}"))?;
    if !metadata.is_file() {
        bail!(
            "refusing privileged target with non-system ELF interpreter: {}",
            interpreter
        );
    }
    if metadata.uid() != 0 {
        bail!(
            "refusing privileged target with non-system ELF interpreter: {}",
            interpreter
        );
    }
    if metadata.mode() & 0o022 != 0 {
        bail!(
            "refusing privileged target with world-writable ELF interpreter: {}",
            interpreter
        );
    }
    Ok(())
}

pub(crate) fn prepare_privileged_executable(
    root: &Path,
    executable: &Path,
    metadata: &store_manifest::ExecutionMetadata,
    source: &fs::File,
) -> Result<()> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::FileExt;
    use std::os::unix::fs::OpenOptionsExt;

    if metadata.uid == u32::MAX || metadata.gid == u32::MAX {
        bail!("refusing invalid declared execution identity");
    }
    if metadata.mode & 0o7777 == 0 {
        bail!("refusing empty declared execution mode");
    }
    let parent = root
        .parent()
        .ok_or_else(|| anyhow::anyhow!("store root has no parent directory"))?;
    let work = tempfile::Builder::new()
        .prefix(".pstratum-exec-")
        .tempdir_in(parent)
        .with_context(|| {
            format!(
                "creating privileged execution directory in {}",
                parent.display()
            )
        })?;
    let temporary = work.path().join("target");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&temporary)
        .with_context(|| format!("creating privileged execution copy {}", temporary.display()))?;
    let size = source
        .metadata()
        .with_context(|| format!("inspecting {}", executable.display()))?
        .len();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut offset = 0u64;
    while offset < size {
        let want = ((size - offset) as usize).min(buffer.len());
        let read = source
            .read_at(&mut buffer[..want], offset)
            .with_context(|| format!("reading {}", executable.display()))?;
        if read == 0 {
            bail!(
                "store executable changed while copying {}",
                executable.display()
            );
        }
        std::io::Write::write_all(&mut file, &buffer[..read])?;
        offset += read as u64;
    }
    let fd = file.as_raw_fd();
    if unsafe { libc::fchown(fd, metadata.uid, metadata.gid) } != 0 {
        bail!(
            "cannot apply declared ownership to privileged execution copy: {}",
            std::io::Error::last_os_error()
        );
    }
    if unsafe { libc::fchmod(fd, metadata.mode as libc::mode_t) } != 0 {
        bail!(
            "cannot apply declared mode to privileged execution copy: {}",
            std::io::Error::last_os_error()
        );
    }
    if let Some(raw) = &metadata.capability_raw {
        let name = CString::new("security.capability").expect("static xattr name");
        if unsafe { libc::fsetxattr(fd, name.as_ptr(), raw.as_ptr().cast(), raw.len(), 0) } != 0 {
            bail!(
                "cannot apply declared file capabilities to privileged execution copy: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    enter_private_mount_namespace()?;
    // Bind via /proc/self/fd so the source cannot be swapped via the
    // predictable temporary path; `file` is still alive here.
    let source_path = CString::new(format!("/proc/self/fd/{fd}"))?;
    let target_path = CString::new(executable.as_os_str().as_bytes())?;
    if unsafe {
        libc::mount(
            source_path.as_ptr(),
            target_path.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        )
    } != 0
    {
        bail!(
            "cannot bind privileged execution copy over {}: {}",
            executable.display(),
            std::io::Error::last_os_error()
        );
    }
    drop(file);
    drop(work);
    Ok(())
}

fn enter_private_mount_namespace() -> Result<()> {
    use std::ffi::CString;
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        bail!(
            "cannot create private mount namespace: {}",
            std::io::Error::last_os_error()
        );
    }
    let root = CString::new("/").expect("static root path");
    if unsafe {
        libc::mount(
            root.as_ptr(),
            root.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        bail!(
            "cannot make mounts private: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}
