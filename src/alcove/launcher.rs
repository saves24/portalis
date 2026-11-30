//! The host entry point: bubblewrap first, Landlock as the fallback.

use anyhow::{bail, Context, Result};
use std::path::Path;

use super::policy::{BindPath, Policy};

/// One argument of the bwrap command line.
enum Arg {
    Text(String),
    Home,
    Pwd,
}

impl Arg {
    fn render(&self) -> String {
        match self {
            Arg::Text(value) => format!("'{value}'"),
            Arg::Home => "\"$HOME\"".to_string(),
            Arg::Pwd => "\"$PWD\"".to_string(),
        }
    }
}

fn text(value: impl Into<String>) -> Arg {
    Arg::Text(value.into())
}

fn bind(args: &mut Vec<Arg>, mode: &str, source: impl Into<String>, target: impl Into<String>) {
    args.push(text(mode));
    args.push(text(source));
    args.push(text(target));
}

fn bind_path(args: &mut Vec<Arg>, mode: &str, path: &BindPath) {
    bind_path_at(args, mode, path, "")
}

fn bind_path_at(args: &mut Vec<Arg>, mode: &str, path: &BindPath, prefix: &str) {
    args.push(text(mode));
    match path {
        BindPath::Home => {
            args.push(Arg::Home);
            args.push(Arg::Home);
        }
        BindPath::Pwd => {
            args.push(Arg::Pwd);
            args.push(Arg::Pwd);
        }
        BindPath::Literal(value) => {
            args.push(text(value.clone()));
            args.push(text(format!("{prefix}{value}")));
        }
    }
}

/// The sandbox mounts for one entry point: a writable tmpfs root with the
/// image's system trees bound read-only, and the caller's home and cwd.
fn arguments(root: &Path, policy: &Policy) -> Vec<Arg> {
    let mut args = vec![text("--tmpfs"), text("/")];
    for dir in ["usr", "etc", "opt", "srv"] {
        let path = root.join(dir);
        if path.exists() {
            bind(
                &mut args,
                "--ro-bind",
                path.to_string_lossy().to_string(),
                format!("/{dir}"),
            );
        }
    }
    for name in ["bin", "sbin", "lib", "lib64", "lib32"] {
        let path = root.join(name);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = std::fs::read_link(&path) {
                args.push(text("--symlink"));
                args.push(text(target.to_string_lossy().to_string()));
                args.push(text(format!("/{name}")));
            }
        } else if meta.is_dir() {
            bind(
                &mut args,
                "--ro-bind",
                path.to_string_lossy().to_string(),
                format!("/{name}"),
            );
        }
    }
    for value in [
        "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/var", "--tmpfs", "/run",
    ] {
        args.push(text(value));
    }
    // Package files live in the alcove and link back to it by absolute path.
    bind(
        &mut args,
        "--ro-bind",
        root.to_string_lossy().to_string(),
        root.to_string_lossy().to_string(),
    );
    for file in ["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"] {
        if Path::new(file).exists() {
            bind(&mut args, "--ro-bind", file, file);
        }
    }
    if Path::new("/etc/ssl/certs").exists() {
        bind(&mut args, "--ro-bind", "/etc/ssl/certs", "/etc/ssl/certs");
    }
    for path in &policy.read {
        if policy.write.contains(path) {
            continue;
        }
        bind_path(&mut args, "--ro-bind", path);
    }
    for path in &policy.write {
        bind_path(&mut args, "--bind", path);
    }
    for path in &policy.host {
        bind_path_at(&mut args, "--ro-bind", path, "/host");
    }
    args.push(text("--setenv"));
    args.push(text("HOME"));
    args.push(Arg::Home);
    args.push(text("--unshare-user"));
    args.push(text("--unshare-pid"));
    args.push(text("--unshare-ipc"));
    args.push(text("--unshare-uts"));
    args.push(text("--unshare-cgroup-try"));
    args.push(text("--cap-drop"));
    args.push(text("ALL"));
    args.push(text("--die-with-parent"));
    args.push(text("--new-session"));
    if policy.write.contains(&BindPath::Pwd) || policy.read.contains(&BindPath::Pwd) {
        args.push(text("--chdir"));
        args.push(Arg::Pwd);
    }
    if !policy.network {
        args.push(text("--unshare-net"));
    }
    args
}

/// The launcher script for one entry point.
pub(crate) fn script(
    alcove: &str,
    pkg: &str,
    root: &Path,
    target: &str,
    policy: &Policy,
) -> Result<String> {
    if !target.starts_with('/') {
        bail!("entry target must be absolute: {target}");
    }
    let bwrap = crate::util::trusted_program("bwrap")
        .map(|path| path.to_string_lossy().to_string())
        .unwrap_or_else(|| "bwrap".to_string());
    let root_text = root.to_string_lossy().to_string();
    let moirse = std::env::current_exe()
        .context("locating the portalis binary for the launcher")?
        .to_string_lossy()
        .to_string();
    for value in [&root_text, &bwrap, &moirse, target, pkg, alcove] {
        if value.contains('\'') || value.contains('\n') {
            bail!("{value} cannot be written into a shell launcher");
        }
    }
    let rendered: Vec<String> = arguments(root, policy).iter().map(Arg::render).collect();
    let home_bound =
        policy.write.contains(&BindPath::Home) || policy.read.contains(&BindPath::Home);
    let pwd_bound = policy.write.contains(&BindPath::Pwd) || policy.read.contains(&BindPath::Pwd);
    let mut guard = String::new();
    if home_bound || pwd_bound {
        guard.push_str(
            "home=$(readlink -f \"$HOME\" 2>/dev/null || printf '%s' \"$HOME\")\n\
             pwd=$(readlink -f \"$PWD\" 2>/dev/null || printf '%s' \"$PWD\")\n",
        );
        guard.push_str("for value in");
        if home_bound {
            guard.push_str(" \"$home\"");
        }
        if pwd_bound {
            guard.push_str(" \"$pwd\"");
        }
        guard.push_str(
            "; do\n  case \"$value\" in\n    /|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*|/etc|/etc/*|/usr|/usr/*|/boot|/boot/*|/var|/var/*)\n      echo \"moirse: refusing to bind $value\" >&2\n      exit 1\n      ;;\n  esac\ndone\n",
        );
    }
    Ok(format!(
        "#!/bin/sh\n# moirse launcher for {pkg} in alcove {alcove}; reinstall to refresh\nset -eu\n\
         root='{root_text}'\nbwrap='{bwrap}'\nmoirse='{moirse}'\ntarget='{target}'\n{guard}\
         if [ -z \"${{PORTALIS_NO_BWRAP:-}}\" ] && \"$bwrap\" --unshare-user --ro-bind / / -- /bin/true 2>/dev/null; then\n\
         exec \"$bwrap\" \\\n  {} \\\n  -- \"$target\" \"$@\"\nfi\n\
         exec \"$moirse\" __landlock-exec \"$root\" '{pkg}' \"$target\" \"$@\"\n",
        rendered.join(" \\\n  ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_root_is_a_tmpfs_with_read_only_system_trees() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("usr")).expect("usr");
        std::fs::create_dir_all(dir.path().join("etc")).expect("etc");
        std::os::unix::fs::symlink("usr/bin", dir.path().join("bin")).expect("bin");
        let args: Vec<String> = arguments(dir.path(), &Policy::default())
            .iter()
            .map(Arg::render)
            .collect();
        assert_eq!(args[0], "'--tmpfs'");
        assert_eq!(args[1], "'/'");
        assert!(args.windows(3).any(|w| w
            == [
                "'--ro-bind'".to_string(),
                format!("'{}'", dir.path().join("usr").display()),
                "'/usr'".to_string()
            ]));
        assert!(args.iter().any(|a| a == "'--symlink'"));
        assert!(args.iter().any(|a| a == "\"$PWD\""));
        assert!(args.iter().any(|a| a == "\"$HOME\""));
    }

    #[test]
    fn the_policy_decides_the_binds() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("usr")).expect("usr");
        let policy = Policy {
            network: false,
            read: vec![BindPath::Literal("/mnt".to_string())],
            write: vec![BindPath::Literal("/data".to_string())],
            ..Policy::default()
        };
        let args: Vec<String> = arguments(dir.path(), &policy)
            .iter()
            .map(Arg::render)
            .collect();
        assert!(args.windows(3).any(|w| w
            == [
                "'--ro-bind'".to_string(),
                "'/mnt'".to_string(),
                "'/mnt'".to_string()
            ]));
        assert!(args.windows(3).any(|w| w
            == [
                "'--bind'".to_string(),
                "'/data'".to_string(),
                "'/data'".to_string()
            ]));
        assert!(args.iter().any(|a| a == "'--unshare-net'"));
    }

    #[test]
    fn host_paths_appear_read_only_under_slash_host() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("usr")).expect("usr");
        let policy = Policy {
            host: vec![BindPath::Literal("/mnt".to_string())],
            ..Policy::default()
        };
        let args: Vec<String> = arguments(dir.path(), &policy)
            .iter()
            .map(Arg::render)
            .collect();
        assert!(args.windows(3).any(|w| w
            == [
                "'--ro-bind'".to_string(),
                "'/mnt'".to_string(),
                "'/host/mnt'".to_string()
            ]));
    }

    #[test]
    fn a_script_quotes_every_literal_and_rejects_quotes() {
        let root = std::path::Path::new("/var/lib/portalis/alcoves/work");
        let text =
            script("work", "curl", root, "/usr/bin/curl", &Policy::default()).expect("script");
        assert!(text.contains("-- \"$target\" \"$@\""));
        assert!(text.contains("'--tmpfs'"));
        assert!(text.contains("refusing to bind"));
        assert!(text.contains("__landlock-exec"));
        assert!(text.contains("PORTALIS_NO_BWRAP"));
        assert!(!text.contains("--unshare-net"));
        let closed = Policy {
            network: false,
            ..Policy::default()
        };
        let text = script("work", "curl", root, "/usr/bin/curl", &closed).expect("script");
        assert!(text.contains("'--unshare-net'"));
        assert!(script("work", "x", root, "bin/x", &Policy::default()).is_err());
    }
}
