//! Per-app sandbox policy for an alcove.

use anyhow::{bail, Context, Result};
use std::path::Path;

/// One path the sandbox binds, either verbatim or through the caller's shell.
#[derive(Debug, PartialEq, Eq, Clone)]
pub(crate) enum BindPath {
    Home,
    Pwd,
    Literal(String),
}

/// What one package may reach from inside its sandbox.
pub(crate) struct Policy {
    pub(crate) network: bool,
    pub(crate) read: Vec<BindPath>,
    pub(crate) write: Vec<BindPath>,
    pub(crate) host: Vec<BindPath>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            network: true,
            read: Vec::new(),
            write: vec![BindPath::Home, BindPath::Pwd],
            host: Vec::new(),
        }
    }
}

/// Paths the package manager keeps for itself.
const FORBIDDEN: [&str; 9] = [
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/var/lib/portalis",
    "/var/db/portalis",
    "/var/log/portalis",
    "/usr/portalis",
    "/etc/portalis",
];

/// Host trees a sandbox may not bind writable.
const WRITE_FORBIDDEN: [&str; 10] = [
    "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/root",
];

/// Reads the policy for one package; a missing file yields the defaults.
pub(crate) fn load(alcoves: &Path, alcove: &str, pkg: &str) -> Result<Policy> {
    load_root(&alcoves.join(alcove), pkg)
}

/// Reads the policy of one package from its alcove root.
pub(crate) fn load_root(root: &Path, pkg: &str) -> Result<Policy> {
    let file = root.join("apps").join(format!("{pkg}.toml"));
    let text = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Policy::default()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", file.display())),
    };
    parse(&text).with_context(|| format!("parsing {}", file.display()))
}

fn parse(text: &str) -> Result<Policy> {
    let conf = crate::util::Conf::parse(text)?;
    for key in conf.keys() {
        if !matches!(key, "network" | "read" | "write" | "host") {
            bail!("unknown policy key {key}");
        }
    }
    let mut policy = Policy {
        network: conf.flag("network", true)?,
        ..Policy::default()
    };
    policy.read = parse_paths(&conf.list("read"), "read", false)?;
    if conf.get("write").is_some() {
        policy.write = parse_paths(&conf.list("write"), "write", true)?;
    }
    policy.host = parse_host_paths(&conf.list("host"))?;
    Ok(policy)
}

fn parse_host_paths(items: &[String]) -> Result<Vec<BindPath>> {
    let mut out = Vec::new();
    for item in items {
        if item == "$HOME" || item == "$PWD" {
            bail!("{item} is only for read and write");
        }
        let path = bind_path(item, false)?;
        if !out.contains(&path) {
            out.push(path);
        }
    }
    Ok(out)
}

fn parse_paths(items: &[String], key: &str, write: bool) -> Result<Vec<BindPath>> {
    let mut out = Vec::new();
    for item in items {
        let path = bind_path(item, write).with_context(|| format!("{key} path {item}"))?;
        if !out.contains(&path) {
            out.push(path);
        }
    }
    Ok(out)
}

fn bind_path(item: &str, write: bool) -> Result<BindPath> {
    match item {
        "$HOME" => return Ok(BindPath::Home),
        "$PWD" => return Ok(BindPath::Pwd),
        _ => {}
    }
    if !item.starts_with('/') {
        bail!("{item} is not an absolute path");
    }
    if item.contains('\'') || item.chars().any(|c| c.is_control()) {
        bail!("{item} cannot be written into a shell launcher");
    }
    let normalized = normalise(item)?;
    if normalized == "/" {
        bail!("the host root cannot be bound");
    }
    for forbidden in FORBIDDEN {
        if normalized == forbidden
            || normalized.starts_with(&format!("{forbidden}/"))
            || forbidden.starts_with(&format!("{normalized}/"))
        {
            bail!("{item} is reserved for the package manager");
        }
    }
    if write {
        for blocked in WRITE_FORBIDDEN {
            if normalized == blocked || normalized.starts_with(&format!("{blocked}/")) {
                bail!("{item} is a system directory and cannot be bound writable");
            }
        }
    } else if !crate::policy::allow_protected_paths()
        && crate::policy::is_protected_path(&normalized)
    {
        bail!("{item} is a protected host path and cannot be bound read-only");
    }
    Ok(BindPath::Literal(normalized))
}

/// Collapses duplicate slashes and `.` components, and refuses `..`.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_policy_keeps_the_current_binds() {
        let policy = Policy::default();
        assert!(policy.network);
        assert!(policy.read.is_empty());
        assert_eq!(policy.write, vec![BindPath::Home, BindPath::Pwd]);
    }

    #[test]
    fn the_file_sets_network_and_paths() {
        let policy =
            parse("network = false\nread = /mnt, /media\nwrite = $HOME, /data\n").expect("policy");
        assert!(!policy.network);
        assert_eq!(
            policy.read,
            vec![
                BindPath::Literal("/mnt".to_string()),
                BindPath::Literal("/media".to_string())
            ]
        );
        assert_eq!(
            policy.write,
            vec![BindPath::Home, BindPath::Literal("/data".to_string())]
        );
    }

    #[test]
    fn a_network_only_file_keeps_the_default_writes() {
        let policy = parse("network = false\n").expect("policy");
        assert_eq!(policy.write, vec![BindPath::Home, BindPath::Pwd]);
    }

    #[test]
    fn paths_outside_the_allowlist_are_rejected() {
        for item in ["mnt", "/", "/proc/self", "/sys", "/dev/null", "/run"] {
            assert!(bind_path(item, false).is_err(), "{item} was accepted");
        }
        assert!(bind_path("/var/lib/portalis/store", false).is_err());
        assert!(bind_path("/mnt/../etc", false).is_err());
        assert!(bind_path("/mnt/it's", false).is_err());
    }

    #[test]
    fn duplicate_paths_are_kept_once() {
        let policy = parse("read = /mnt, /mnt\n").expect("policy");
        assert_eq!(policy.read.len(), 1);
    }

    #[test]
    fn the_host_list_keeps_absolute_paths_only() {
        let policy = parse("host = /mnt\n").expect("policy");
        assert_eq!(policy.host, vec![BindPath::Literal("/mnt".to_string())]);
        assert!(parse("host = $HOME\n").is_err());
        assert!(parse("host = /home\n").is_err());
    }

    #[test]
    fn a_bad_path_is_refused() {
        assert!(parse("network = false\nread = /mnt, /proc, /data\n").is_err());
    }
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn ancestors_and_aliases_of_reserved_paths_are_refused() {
        for item in ["/var", "/var/lib", "//proc", "/var/lib/portalis/."] {
            assert!(bind_path(item, false).is_err(), "{item} was accepted");
        }
    }

    #[test]
    fn a_write_bind_cannot_name_a_system_tree() {
        for item in ["/etc", "/usr", "/etc/portalis"] {
            assert!(bind_path(item, true).is_err(), "{item} was accepted");
        }
        assert!(bind_path("/mnt", true).is_ok());
    }
}
