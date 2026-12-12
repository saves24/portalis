//! Compatibility runner for launchers written before the container refactor.
//!
//! These launchers used a hidden Landlock entry when bubblewrap could not
//! create a user namespace. The current launcher format always uses bubblewrap,
//! but existing installations may still use that fallback; keep it working
//! without changing the launcher's visible command line.

use anyhow::{bail, Context, Result};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::container::env;

#[derive(Default)]
struct LegacyPolicy {
    network: bool,
    read: Vec<LegacyBind>,
    write: Vec<LegacyBind>,
    host: Vec<LegacyBind>,
}

enum LegacyBind {
    Home,
    Pwd,
    Literal(String),
}

fn bindable_runtime_path(path: &Path) -> bool {
    let text = path.to_string_lossy();
    if text == "/" || text == "/var" {
        return false;
    }
    for root in [
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/etc",
        "/usr",
        "/boot",
        "/root",
        "/var/lib/portalis",
        "/var/db/portalis",
        "/var/log/portalis",
        "/var/portalis",
        "/usr/portalis",
        "/etc/portalis",
    ] {
        if text == root || text.starts_with(&format!("{root}/")) {
            return false;
        }
    }
    true
}

fn checked_runtime_path(value: std::ffi::OsString, what: &str) -> Result<PathBuf> {
    let path = PathBuf::from(value);
    let canonical = path
        .canonicalize()
        .with_context(|| format!("resolving {what} {}", path.display()))?;
    if !bindable_runtime_path(&canonical) {
        bail!(
            "refusing to bind {what} at a system path: {}",
            canonical.display()
        );
    }
    Ok(canonical)
}

fn bind_path(item: &str, write: bool) -> Result<LegacyBind> {
    match item {
        "$HOME" => return Ok(LegacyBind::Home),
        "$PWD" => return Ok(LegacyBind::Pwd),
        _ => {}
    }
    if !item.starts_with('/') {
        bail!("legacy policy path is not absolute: {item}");
    }
    if item.contains('\'') || item.chars().any(char::is_control) {
        bail!("legacy policy path cannot be represented in a shell launcher: {item}");
    }
    let normalized = normalise(item)?;
    if normalized == "/" {
        bail!("legacy policy binds the host root");
    }
    for forbidden in [
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/var/lib/portalis",
        "/var/db/portalis",
        "/var/log/portalis",
        "/usr/portalis",
        "/etc/portalis",
    ] {
        if normalized == forbidden
            || normalized.starts_with(&format!("{forbidden}/"))
            || forbidden.starts_with(&format!("{normalized}/"))
        {
            bail!("legacy policy path is reserved for the package manager: {item}");
        }
    }
    if write {
        for blocked in [
            "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot",
            "/root", "/var",
        ] {
            if normalized == blocked || normalized.starts_with(&format!("{blocked}/")) {
                bail!("legacy policy would make a system directory writable: {item}");
            }
        }
    }
    if !crate::policy::allow_protected_paths() && crate::policy::is_protected_path(&normalized) {
        bail!("legacy policy path is protected and cannot be bound: {item}");
    }
    Ok(LegacyBind::Literal(normalized))
}

fn normalise(item: &str) -> Result<String> {
    use std::path::Component;
    let mut parts = Vec::new();
    for component in Path::new(item).components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => parts.push(name.to_string_lossy().to_string()),
            Component::ParentDir | Component::Prefix(_) => bail!("{item} contains .."),
        }
    }
    Ok(format!("/{}", parts.join("/")))
}

fn load_policy(root: &Path, package: &str) -> Result<LegacyPolicy> {
    let apps = root.join("apps");
    if let Ok(metadata) = std::fs::symlink_metadata(&apps) {
        if metadata.file_type().is_symlink() {
            bail!(
                "{} must be a directory, not a symbolic link",
                apps.display()
            );
        }
        if !metadata.is_dir() {
            bail!("{} is not a directory", apps.display());
        }
    }
    let file = apps.join(format!("{package}.toml"));
    let metadata = match std::fs::symlink_metadata(&file) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LegacyPolicy::default())
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", file.display())),
    };
    if metadata.file_type().is_symlink() {
        bail!(
            "{} must be a regular policy file, not a symbolic link",
            file.display()
        );
    }
    if !metadata.is_file() {
        bail!("{} is not a regular policy file", file.display());
    }
    let text =
        std::fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
    let conf =
        crate::util::Conf::parse(&text).with_context(|| format!("parsing {}", file.display()))?;
    let mut policy = LegacyPolicy {
        network: conf.flag("network", false)?,
        ..LegacyPolicy::default()
    };
    for key in conf.keys() {
        if !matches!(
            key,
            "network"
                | "read"
                | "write"
                | "host"
                | "memory_max_mb"
                | "cpu_seconds"
                | "pids_max"
                | "tmpfs_mb"
        ) {
            bail!("unknown legacy policy key {key}");
        }
    }
    for item in conf.list("read") {
        policy.read.push(bind_path(&item, false)?);
    }
    for item in conf.list("write") {
        policy.write.push(bind_path(&item, true)?);
    }
    for item in conf.list("host") {
        if item == "$HOME" || item == "$PWD" {
            bail!("{item} is only for read and write");
        }
        policy.host.push(bind_path(&item, false)?);
    }
    Ok(policy)
}

fn runtime_paths(bindings: &[LegacyBind], write: bool) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for binding in bindings {
        let (path, check_policy) = match binding {
            LegacyBind::Home => {
                let Some(home) = std::env::var_os("HOME") else {
                    continue;
                };
                (Some(checked_runtime_path(home, "HOME")?), false)
            }
            LegacyBind::Pwd => (
                std::env::current_dir()
                    .ok()
                    .map(|cwd| checked_runtime_path(cwd.into_os_string(), "PWD"))
                    .transpose()?,
                false,
            ),
            LegacyBind::Literal(value) => match Path::new(value).canonicalize() {
                Ok(canonical) => (Some(canonical), true),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("resolving legacy policy path {value}"))
                }
            },
        };
        let Some(path) = path else {
            continue;
        };
        if check_policy {
            // The policy check and the Landlock rule both use the resolved
            // target, so a symlink cannot widen a literal grant.
            bind_path(&path.to_string_lossy(), write)?;
        }
        paths.push(path);
    }
    Ok(paths)
}

fn allowed_root(paths: &crate::paths::Paths, root: &Path) -> Result<()> {
    let canonical = root
        .canonicalize()
        .with_context(|| format!("resolving {}", root.display()))?;
    let complete = root.join(".complete").exists()
        || root
            .parent()
            .map(|parent| parent.join("manifest.json").is_file())
            .unwrap_or(false);
    if !complete {
        bail!(
            "legacy launcher root is not a complete container: {}",
            root.display()
        );
    }
    let mut allowed = vec![
        paths.containers_dir(),
        paths.state_dir().join("alcoves"),
        paths.under_path(Path::new("/var/lib/portalis/containers")),
        paths.under_path(Path::new("/var/lib/portalis/alcoves")),
    ];
    allowed.retain(|path| path.exists());
    if !allowed.iter().any(|path| canonical.starts_with(path)) {
        bail!(
            "legacy launcher root is outside Portalis containers: {}",
            canonical.display()
        );
    }
    Ok(())
}

fn apply_environment(command: &mut Command) {
    command.env_clear();
    command.env("PATH", env::PATH);
    if let Ok(home) = std::env::var("HOME") {
        command.env("HOME", home);
    }
    for (name, value) in env::preserved() {
        command.env(name, value);
    }
}

/// Runs an old alcove target under Landlock. This is reached only through the
/// hidden launcher command, never by normal CLI dispatch.
pub(crate) fn exec(root: &str, package: &str, target: &str, args: &[String]) -> Result<()> {
    let paths = crate::paths::Paths::new();
    let root = PathBuf::from(root);
    if !root.is_absolute() {
        bail!("legacy launcher root is not absolute: {}", root.display());
    }
    if !crate::recipe::valid_package_name(package) {
        bail!("invalid package name in legacy launcher: {package:?}");
    }
    allowed_root(&paths, &root)?;
    if !target.starts_with('/') || target.split('/').any(|part| part == "..") {
        bail!("legacy entry target must be a clean absolute path: {target}");
    }
    let canonical_root = root
        .canonicalize()
        .with_context(|| format!("resolving {}", root.display()))?;
    let host = canonical_root
        .join(target.trim_start_matches('/'))
        .canonicalize()
        .with_context(|| format!("resolving entry {target}"))?;
    if !host.starts_with(&canonical_root) {
        bail!("legacy entry target escapes the container: {target}");
    }
    // The fallback runs with the caller's credentials; root needs an explicit
    // opt-in because it is weaker than bubblewrap.
    if unsafe { libc::geteuid() == 0 }
        && !crate::util::root_env_flag("PORTALIS_ALLOW_ROOT_LANDLOCK")
    {
        bail!(
            "refusing to run a legacy container as root without bubblewrap; install bubblewrap \
             or set PORTALIS_ALLOW_ROOT_LANDLOCK=1 after reviewing the weaker isolation"
        );
    }
    let policy = load_policy(&canonical_root, package)?;
    if !policy.host.is_empty() {
        bail!("a legacy policy with host paths needs bubblewrap");
    }
    let mut writable = runtime_paths(&policy.write, true)?;
    let readable = runtime_paths(&policy.read, false)?;
    let temporary = tempfile::Builder::new()
        .prefix("portalis-legacy-")
        .tempdir_in(std::env::temp_dir())
        .context("creating the legacy sandbox temporary directory")?;
    writable.push(temporary.path().to_path_buf());
    let ruleset = crate::landlock::Ruleset::for_alcove(
        &canonical_root,
        &writable,
        &readable,
        policy.network,
    )?;
    let filter = if policy.network {
        None
    } else {
        Some(crate::util::process::socket_filter()?)
    };
    let mut command = Command::new(&host);
    apply_environment(&mut command);
    command.args(args).env("TMPDIR", temporary.path());
    // Safety: the closure only calls async-signal-safe libc functions and the
    // ruleset/filter were built before the fork.
    unsafe {
        command.pre_exec(crate::util::process::landlock_child_setup(
            Some(ruleset.raw_fd()),
            filter,
        ));
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("running legacy container target {}", host.display()))?;
    let status = child
        .wait()
        .context("waiting for the legacy container target")?;
    drop(temporary);
    if let Some(code) = status.code() {
        if code != 0 {
            std::process::exit(code);
        }
    } else {
        bail!("the legacy container target ended without an exit status");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn a_symlink_to_a_system_directory_is_rejected_for_write() {
        let dir = tempfile::tempdir().expect("tempdir");
        let link = dir.path().join("data");
        symlink("/etc", &link).expect("symlink");
        let result = runtime_paths(
            &[LegacyBind::Literal(link.to_string_lossy().to_string())],
            true,
        );
        assert!(
            result.is_err(),
            "a symlink to /etc must not become writable"
        );
    }

    #[test]
    fn a_symlink_to_an_allowed_directory_is_resolved() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("data");
        std::fs::create_dir(&target).expect("target");
        let link = dir.path().join("link");
        symlink(&target, &link).expect("symlink");
        let paths = runtime_paths(
            &[LegacyBind::Literal(link.to_string_lossy().to_string())],
            true,
        )
        .expect("allowed symlink");
        assert_eq!(
            paths,
            vec![target.canonicalize().expect("canonical target")]
        );
    }
}
