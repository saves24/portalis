use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

mod config;
mod limits;
pub(crate) mod process;
pub(crate) mod sandbox;
pub use config::{load_conf, Conf};
pub(crate) use limits::apply_limits;
pub(crate) use limits::ensure_free_space;
pub(crate) use limits::ensure_free_space_for;
pub use limits::{build_timeout_seconds, default_limits, set_limits, Limits};
pub(crate) use process::{become_subreaper, stop_build_descendants, trusted_program, BUILD_PATH};
pub use process::{capture_unprivileged, jobs, run_logged_as, run_unprivileged, set_jobs};
pub use sandbox::{build_confinement, sandbox_enabled, SandboxPolicy};

use std::path::Path;

/// Build logs kept per package; older ones are pruned.
pub const BUILD_LOGS_PER_PACKAGE: usize = 50;

/// Makes a directory entry change durable.
pub fn sync_dir(dir: &Path) -> std::io::Result<()> {
    let handle = std::fs::File::open(dir)?;
    handle.sync_all()
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex(&hasher.finalize())
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    sha256_file_handle(&mut file).with_context(|| format!("reading {}", path.display()))
}

/// Hashes an already-open file, reading from the start and rewinding the
/// descriptor afterwards.
pub fn sha256_file_handle(file: &mut std::fs::File) -> Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Held for the lifetime of a mutating command; serializes install, upgrade,
/// remove, rollback and the container mutations that share the state lock.
pub struct StateLock {
    // Fields drop in declaration order. Keep the external lock last so it is
    // still held while the state lock is released.
    _file: std::fs::File,
    _external: std::fs::File,
}

static QUIET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Silences the progress lines a long command prints while it works.
pub fn set_quiet(quiet: bool) {
    QUIET.store(quiet, std::sync::atomic::Ordering::Relaxed);
}

/// One line about what a command is doing.
pub fn note(text: &str) {
    if !QUIET.load(std::sync::atomic::Ordering::Relaxed) {
        eprintln!("{text}");
    }
}

/// Reports a recoverable problem. Warnings always print, even with `--quiet`;
/// only progress lines are suppressed. Keeping the prefix here makes warning
/// output consistent across commands.
pub fn warn(arguments: std::fmt::Arguments<'_>) {
    eprintln!("warning: {arguments}");
}

/// Reads a switch from the environment. It is accepted only for real and
/// effective uid zero; only 1/true/yes/on turn it on.
pub fn root_env_flag(name: &str) -> bool {
    if !raw_env_flag(name) {
        return false;
    }
    running_as_root()
}

fn running_as_root() -> bool {
    // Safety: getuid and geteuid read the process credentials.
    unsafe { libc::getuid() == 0 && libc::geteuid() == 0 }
}

/// True when the process has real and effective uid zero.
pub(crate) fn is_root() -> bool {
    running_as_root()
}

/// Refuses to fork when other threads are running; a child of a threaded
/// process may not call the allocator or the standard library.
pub(crate) fn require_single_threaded() -> anyhow::Result<()> {
    #[cfg(test)]
    {
        Ok(())
    }
    #[cfg(not(test))]
    {
        let count = std::fs::read_dir("/proc/self/task")
            .context("counting process threads in /proc/self/task")?
            .count();
        require_single_threaded_with_count(count)
    }
}

fn require_single_threaded_with_count(count: usize) -> anyhow::Result<()> {
    if count > 1 {
        anyhow::bail!("refusing to fork with {count} threads running");
    }
    Ok(())
}

pub(crate) fn private_dir() -> Result<std::path::PathBuf> {
    use std::os::unix::fs::DirBuilderExt as _;

    let base = std::env::temp_dir();
    for attempt in 0..64u32 {
        let path = base.join(format!("portalis-{}-{attempt}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("creating {}", path.display()));
            }
        }
    }
    bail!("no free temporary directory name under {}", base.display())
}

/// Removes `portalis-<pid>-<attempt>` directories left by dead processes.
pub(crate) fn cleanup_private_dirs() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    let current = std::process::id();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Some((pid, _)) = private_dir_name(&name) else {
            continue;
        };
        if pid == current || process_is_alive(pid) {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.file_type().is_dir() {
            continue;
        }
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } {
            continue;
        }
        let _ = std::fs::remove_dir_all(&path);
    }
}

fn private_dir_name(name: &str) -> Option<(u32, u32)> {
    let rest = name.strip_prefix("portalis-")?;
    let (pid, attempt) = rest.split_once('-')?;
    if attempt.is_empty() || attempt.contains('-') {
        return None;
    }
    Some((pid.parse().ok()?, attempt.parse().ok()?))
}

fn process_is_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    if unsafe { libc::kill(pid as i32, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

pub(crate) fn chown_tree(path: &Path, uid: u32, gid: u32) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_symlink())
        .unwrap_or(false)
    {
        bail!("refusing to chown symlink {}", path.display());
    }
    if let Err(error) = std::os::unix::fs::lchown(path, Some(uid), Some(gid)) {
        if error.kind() != std::io::ErrorKind::NotFound {
            return Err(error).with_context(|| format!("chown {}", path.display()));
        }
    }
    for entry in walkdir::WalkDir::new(path)
        .follow_links(false)
        .follow_root_links(false)
    {
        let entry = entry?;
        let metadata = entry.path().symlink_metadata()?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.uid() != uid || metadata.gid() != gid {
            if let Err(error) = std::os::unix::fs::lchown(entry.path(), Some(uid), Some(gid)) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    return Err(error).with_context(|| format!("chown {}", entry.path().display()));
                }
            }
        }
        if entry.file_type().is_dir() {
            let mode = metadata.permissions().mode() | 0o700;
            std::fs::set_permissions(entry.path(), std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("setting the mode of {}", entry.path().display()))?;
        }
    }
    Ok(())
}

pub(crate) fn chown_dir(path: &Path, uid: u32, gid: u32) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let metadata =
        std::fs::symlink_metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("refusing to chown non-directory {}", path.display());
    }
    let name = CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("invalid path {}", path.display()))?;
    // Safety: the C string is valid for the duration of the call.
    if unsafe { libc::chown(name.as_ptr(), uid, gid) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("chown {}", path.display()));
    }
    Ok(())
}

pub(crate) fn single_directory(root: &Path) -> Result<std::path::PathBuf> {
    let mut directories = Vec::new();
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            directories.push(entry.path());
        }
    }
    match directories.len() {
        1 => Ok(directories.remove(0)),
        0 => bail!("archive has no top-level directory"),
        _ => bail!("archive has multiple top-level directories; set source.dir"),
    }
}

pub(crate) fn normalize_relative(path: &str) -> String {
    let mut rest = path.trim_start_matches('/');
    while let Some(stripped) = rest.strip_prefix("./") {
        rest = stripped.trim_start_matches('/');
    }
    rest.to_string()
}

pub(crate) fn declared_groups(
    paths: &crate::paths::Paths,
    allowed_setgid: &[String],
) -> Result<std::collections::HashMap<String, u32>> {
    let mut groups = std::collections::HashMap::new();
    for entry in allowed_setgid {
        let (path, group) = entry
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("install.setgid entry {entry} names no group"))?;
        let gid = if group.chars().all(|character| character.is_ascii_digit()) {
            group
                .parse::<u32>()
                .with_context(|| format!("install.setgid gid {group} does not fit in 32 bits"))?
        } else {
            resolve_group(paths, group)?
        };
        groups.insert(normalize_relative(path), gid);
    }
    Ok(groups)
}

pub(crate) fn check_setgid_groups(
    paths: &crate::paths::Paths,
    allowed_setgid: &[String],
) -> Result<()> {
    declared_groups(paths, allowed_setgid)?;
    Ok(())
}

fn resolve_group(paths: &crate::paths::Paths, name: &str) -> Result<u32> {
    let file = paths.target_root().join("etc/group");
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "the system has no group named {name} ({} is missing)",
                file.display()
            )
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", file.display())),
    };
    for line in text.lines() {
        let mut fields = line.split(':');
        if fields.next() != Some(name) {
            continue;
        }
        let _password = fields.next();
        let gid = fields
            .next()
            .ok_or_else(|| anyhow::anyhow!("{} has a short line for {name}", file.display()))?;
        return gid
            .trim()
            .parse::<u32>()
            .with_context(|| format!("gid for {name} in {}", file.display()));
    }
    bail!("the system has no group named {name} in {}", file.display())
}

pub fn env_flag(name: &str) -> bool {
    if root_only_override(name) {
        return root_env_flag(name);
    }
    raw_env_flag(name)
}

fn raw_env_flag(name: &str) -> bool {
    parse_env_flag(std::env::var(name).ok())
}

fn parse_env_flag(value: Option<String>) -> bool {
    value.is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn root_only_override(name: &str) -> bool {
    matches!(
        name,
        "PORTALIS_ALLOW_UNSIGNED"
            | "PORTALIS_ALLOW_PATH_LEAK"
            | "PORTALIS_ALLOW_UNVERIFIED"
            | "PORTALIS_ALLOW_WRITABLE_PARENT"
            | "PORTALIS_ALLOW_PROTECTED_PATHS"
            | "PORTALIS_ROOT_BUILD"
            | "PORTALIS_KEEP_PRIVILEGED"
            | "PORTALIS_NO_BWRAP"
            | "PORTALIS_WIDE_READ"
            | "PORTALIS_FORCE"
            | "PORTALIS_UPDATE_PIN"
    )
}

pub(crate) fn report_security_overrides() {
    const OVERRIDES: &[&str] = &[
        "PORTALIS_ALLOW_UNSIGNED",
        "PORTALIS_ALLOW_PATH_LEAK",
        "PORTALIS_ALLOW_UNVERIFIED",
        "PORTALIS_ALLOW_WRITABLE_PARENT",
        "PORTALIS_ALLOW_PROTECTED_PATHS",
        "PORTALIS_ROOT_BUILD",
        "PORTALIS_KEEP_PRIVILEGED",
        "PORTALIS_NO_BWRAP",
        "PORTALIS_WIDE_READ",
        "PORTALIS_FORCE",
        "PORTALIS_UPDATE_PIN",
        "PORTALIS_DRY_RUN",
        "PORTALIS_LOCAL",
    ];
    let active: Vec<_> = OVERRIDES
        .iter()
        .copied()
        .filter(|name| root_env_flag(name))
        .collect();
    if !active.is_empty() {
        crate::util::warn(format_args!(
            "root-only security overrides active: {}",
            active.join(", ")
        ));
    }
}

/// Creates a new file readable and writable by its owner only.
pub(crate) fn create_private(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))
}

/// Reads a regular file without following its final path component.
pub(crate) fn read_regular_nofollow(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    if !file
        .metadata()
        .with_context(|| format!("reading metadata for {}", path.display()))?
        .is_file()
    {
        bail!("{} is not a regular file", path.display());
    }
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(contents)
}

/// Opens a private file for writing, creating or truncating it.
pub(crate) fn open_private(path: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))
}

pub fn lock_state(paths: &crate::paths::Paths) -> Result<StateLock> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    // 300 s when applying pending, 30 s for other commands.
    let default_secs = if env_flag("PORTALIS_APPLY_PENDING") {
        300
    } else {
        30
    };
    let timeout = std::env::var("PORTALIS_LOCK_TIMEOUT")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(std::time::Duration::from_secs)
        .unwrap_or(std::time::Duration::from_secs(default_secs));

    // The external lock survives deletion of /portalis and excludes the
    // initializer. Acquire it before the state lock so a writer cannot hold
    // the state lock while portalisd recreates the data root.
    let external_path = paths.cross_process_lock_file();
    if let Some(parent) = external_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    let external = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&external_path)
        .with_context(|| format!("opening {}", external_path.display()))?;
    let _ = external.set_permissions(std::fs::Permissions::from_mode(0o600));
    lock_exclusive(&external, &external_path, timeout)?;

    std::fs::create_dir_all(paths.state_dir())?;
    let path = paths.lock_file();
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .with_context(|| format!("opening {}", path.display()))?;
    let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    lock_exclusive(&file, &path, timeout)?;
    Ok(StateLock {
        _external: external,
        _file: file,
    })
}

fn lock_exclusive(
    file: &std::fs::File,
    path: &Path,
    timeout: std::time::Duration,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let started = std::time::Instant::now();
    let mut waiting = false;
    loop {
        // Safety: flock only reads the valid file descriptor; it does not touch
        // memory and the descriptor stays open through the returned guard.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock && !waiting {
            waiting = true;
            note(&format!(
                "waiting  another operation holds {}",
                path.display()
            ));
        }
        if error.kind() != std::io::ErrorKind::WouldBlock {
            bail!("cannot lock {}: {error}", path.display());
        }
        if started.elapsed() >= timeout {
            return Err(crate::error::Coded::new(
                crate::error::Code::LockTimeout,
                format!(
                    "cannot lock {}: another command has held it for {}s (set PORTALIS_LOCK_TIMEOUT to wait longer)",
                    path.display(),
                    timeout.as_secs()
                ),
            )
            .into());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// True when the log file was written for this package. The first line carries
/// the name.
pub(crate) fn log_is_for(path: &std::path::Path, package: &str) -> bool {
    log_package(path).as_deref() == Some(package)
}

/// The package name on the first line of a build log.
pub(crate) fn log_package(path: &std::path::Path) -> Option<String> {
    use std::io::BufRead;
    let file = std::fs::File::open(path).ok()?;
    let mut head = String::new();
    std::io::BufReader::new(file).read_line(&mut head).ok()?;
    let rest = head.strip_prefix("portalis build ")?;
    rest.split_whitespace().next().map(|name| name.to_string())
}

/// Formats a byte count for human-readable output.
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// User id that builds and unpacks run as.
pub const BUILD_UID: u32 = 65534;
/// Group id that builds and unpacks run as.
pub const BUILD_GID: u32 = 65534;

#[cfg(test)]
mod tests {
    use crate::util::limits::ceiling_within;
    use crate::util::sandbox::{network_left_open, read_only_view};

    #[test]
    fn single_thread_guard_checks_the_supplied_count() {
        assert!(super::require_single_threaded_with_count(1).is_ok());
        assert!(super::require_single_threaded_with_count(2).is_err());
    }

    #[test]
    fn security_overrides_are_registered_as_root_only() {
        for name in [
            "PORTALIS_ALLOW_UNSIGNED",
            "PORTALIS_ALLOW_PATH_LEAK",
            "PORTALIS_ALLOW_UNVERIFIED",
            "PORTALIS_ALLOW_WRITABLE_PARENT",
            "PORTALIS_ALLOW_PROTECTED_PATHS",
            "PORTALIS_ROOT_BUILD",
            "PORTALIS_KEEP_PRIVILEGED",
            "PORTALIS_NO_BWRAP",
            "PORTALIS_WIDE_READ",
            "PORTALIS_FORCE",
            "PORTALIS_UPDATE_PIN",
        ] {
            assert!(super::root_only_override(name), "{name} was not gated");
        }
    }

    #[test]
    fn the_build_view_never_mounts_the_whole_root() {
        for (host, inside) in read_only_view() {
            assert_ne!(host, "/", "the host root was mounted: {inside}");
            assert!(host.starts_with('/'), "a relative mount crept in: {host}");
        }
    }

    #[test]
    fn the_build_view_offers_the_toolchain() {
        let view = read_only_view();
        for wanted in ["/usr/bin", "/usr/lib", "/usr/include"] {
            assert!(
                view.iter().any(|(host, _)| host == wanted),
                "{wanted} is missing from the build view"
            );
        }
    }

    #[test]
    fn an_offline_step_is_refused_without_confinement() {
        assert!(network_left_open(false, "none"));
    }

    #[test]
    fn an_offline_step_is_allowed_with_socket_confinement() {
        assert!(!network_left_open(false, "bubblewrap"));
        assert!(!network_left_open(false, "landlock"));
    }

    #[test]
    fn a_step_that_may_use_the_network_is_never_refused() {
        assert!(!network_left_open(true, "none"));
        assert!(!network_left_open(true, "landlock"));
    }

    #[test]
    fn only_a_truthy_value_turns_a_switch_on() {
        for value in ["0", "", "false", "no", "off", " 0 "] {
            assert!(
                !super::parse_env_flag(Some(value.to_string())),
                "{value:?} enabled the switch"
            );
        }
        for value in ["1", "true", "YES", " on "] {
            assert!(
                super::parse_env_flag(Some(value.to_string())),
                "{value:?} did not enable it"
            );
        }
        assert!(!super::parse_env_flag(None), "an unset switch was on");
    }

    use super::*;
    use crate::util::config::{split_list, strip_comment};

    #[test]
    fn a_ceiling_never_exceeds_what_was_inherited() {
        let infinite = u64::MAX;
        assert_eq!(ceiling_within(4096, 1024, infinite), 1024);
        assert_eq!(ceiling_within(4096, infinite, 2048), 2048);
        assert_eq!(ceiling_within(4096, infinite, infinite), 4096);
        assert_eq!(ceiling_within(4096, 512, 2048), 512);
    }

    #[test]
    fn conf_parses_values_lists_and_blocks() {
        let conf = Conf::parse(
            "# comment\n\
             package.name = xkbcomp\n\
             package.version = \"1.4.7\"\n\
             build.args = --disable-static, \"--with-x,really\"\n\
             build.network = false\n\
             hooks.ldconfig = true\n\
             build.patch.0.content = <<DIFF\n\
             --- a/x\n\
             +++ b/x\n\
             DIFF\n",
        )
        .expect("parses");
        assert_eq!(conf.get("package.name").as_deref(), Some("xkbcomp"));
        assert_eq!(conf.get("package.version").as_deref(), Some("1.4.7"));
        assert_eq!(
            conf.list("build.args"),
            vec![
                "--disable-static".to_string(),
                "--with-x,really".to_string()
            ]
        );
        assert!(!conf.flag("build.network", true).expect("flag"));
        assert!(conf.flag("hooks.ldconfig", false).expect("flag"));
        assert_eq!(
            conf.get("build.patch.0.content").as_deref(),
            Some("--- a/x\n+++ b/x\n")
        );
    }

    #[test]
    fn conf_repeats_blocks_and_strips_trailing_comments() {
        let text = "\
build.patch = <<PATCH
file = a.patch
content = <<DIFF
--- a/x
+++ b/x
DIFF
PATCH
build.patch = <<PATCH
file = b.patch
PATCH
name = value # trailing note
quoted = \"keep # inside\"
";
        let conf = Conf::parse_with(text, &["build.patch"]).expect("parses");
        let patches = conf.all("build.patch");
        assert_eq!(patches.len(), 2);
        let first = Conf::parse(&patches[0]).expect("inner patch");
        assert_eq!(first.get("file").as_deref(), Some("a.patch"));
        assert_eq!(first.get("content").as_deref(), Some("--- a/x\n+++ b/x\n"));
        assert_eq!(conf.get("name").as_deref(), Some("value"));
        assert_eq!(conf.get("quoted").as_deref(), Some("keep # inside"));
    }

    #[test]
    fn conf_rejects_malformed_lines_and_unterminated_blocks() {
        assert!(Conf::parse("no separator here\n").is_err());
        assert!(Conf::parse("bad key = value\n").is_err());
        assert!(Conf::parse("key = <<END\nbody\n").is_err());
        assert!(Conf::parse("key = maybe\n")
            .and_then(|conf| conf.flag("key", false))
            .is_err());
        assert!(Conf::parse("key = 1\nkey = 2\n").is_err());
    }

    #[test]
    fn state_lock_creates_the_lock_file() {
        let dir = tempfile::tempdir().unwrap();
        let paths = crate::paths::Paths::at(dir.path());
        let _lock = lock_state(&paths).unwrap();
        assert!(paths.lock_file().exists());
    }

    #[test]
    fn build_sandbox_allows_declared_writable() {
        if !sandbox_enabled() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let writable = dir.path().join("rw");
        std::fs::create_dir_all(&writable).unwrap();
        let policy = SandboxPolicy {
            network: false,
            writable: vec![writable.to_string_lossy().into_owned()],
            read: Vec::new(),
            deps: Vec::new(),
            workspace: None,
        };
        let mut log = std::fs::File::create(dir.path().join("log")).unwrap();
        let target = writable.join("ok");
        let result = run_logged_as(
            "sh",
            &["-c".to_string(), format!("touch {}", target.display())],
            dir.path(),
            &mut log,
            &[],
            Some((0, 0)),
            Some(&policy),
        );
        assert!(result.is_ok(), "writable path was rejected: {result:?}");
        assert!(target.exists());
    }

    #[test]
    fn build_sandbox_defaults_to_no_network() {
        if !sandbox_enabled() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut log = std::fs::File::create(dir.path().join("log")).unwrap();
        let probe = "tail -n +3 /proc/net/dev | grep -v 'lo:' | grep -q ':'";
        let blocked = run_logged_as(
            "sh",
            &["-c".to_string(), probe.to_string()],
            dir.path(),
            &mut log,
            &[],
            Some((0, 0)),
            None,
        );
        assert!(blocked.is_err(), "network namespace was not isolated");
        let policy = SandboxPolicy {
            network: true,
            writable: Vec::new(),
            read: Vec::new(),
            deps: Vec::new(),
            workspace: None,
        };
        let allowed = run_logged_as(
            "sh",
            &["-c".to_string(), probe.to_string()],
            dir.path(),
            &mut log,
            &[],
            Some((0, 0)),
            Some(&policy),
        );
        assert!(
            allowed.is_ok(),
            "network=true did not share the host network"
        );
    }

    #[test]
    fn state_lock_serializes_writers() {
        use std::time::{Duration, Instant};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let held = lock_state(&crate::paths::Paths::at(&path)).unwrap();
        let started = Instant::now();
        let waiter = std::thread::spawn(move || {
            let _lock = lock_state(&crate::paths::Paths::at(&path)).unwrap();
            Instant::now()
        });
        std::thread::sleep(Duration::from_millis(200));
        drop(held);
        let acquired = waiter.join().unwrap();
        assert!(
            acquired.duration_since(started) >= Duration::from_millis(150),
            "second lock was not serialized"
        );
    }

    #[test]
    fn build_sandbox_makes_usr_read_only() {
        if !sandbox_enabled() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let mut log = std::fs::File::create(dir.path().join("log")).unwrap();
        let result = run_logged_as(
            "sh",
            &["-c".to_string(), "test ! -w /usr/bin".to_string()],
            dir.path(),
            &mut log,
            &[],
            Some((0, 0)),
            None,
        );
        assert!(
            result.is_ok(),
            "sandbox did not make /usr/bin read-only: {result:?}"
        );
    }

    #[test]
    fn only_private_directory_names_are_recognized() {
        assert_eq!(private_dir_name("portalis-123-0"), Some((123, 0)));
        assert_eq!(private_dir_name("portalis-1-63"), Some((1, 63)));
        assert_eq!(private_dir_name("portalis-proc-1"), None);
        assert_eq!(private_dir_name("portalis-1-2-3"), None);
        assert_eq!(private_dir_name("portalis-1-"), None);
    }

    #[test]
    fn a_hash_inside_quotes_belongs_to_the_value() {
        assert_eq!(strip_comment("a 'b#c' d"), "a 'b#c' d");
        assert_eq!(strip_comment(r#"a "b#c" d"#), r#"a "b#c" d"#);
        assert_eq!(strip_comment("a b # c"), "a b ");
    }

    #[test]
    fn a_quoted_comma_stays_inside_one_item() {
        let items = split_list(r#"/a,"/b,c",'/d,e'"#);
        assert_eq!(items, vec!["/a", "/b,c", "/d,e"]);
    }
}
