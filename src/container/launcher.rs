//! The host entry point: a bubblewrap launcher.

use anyhow::{bail, Context, Result};
use std::path::Path;

use super::policy::{BindPath, Policy};

/// One argument of the bwrap command line.
enum Arg {
    Text(String),
    Home,
    HomeSubdir(String),
    Pwd,
}

impl Arg {
    fn render(&self) -> String {
        match self {
            Arg::Text(value) => shell_quote(value),
            Arg::Home => "\"$HOME\"".to_string(),
            Arg::HomeSubdir(value) => {
                let escaped = value
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('$', "\\$")
                    .replace('`', "\\`");
                format!("\"$HOME/{escaped}\"")
            }
            Arg::Pwd => "\"$PWD\"".to_string(),
        }
    }
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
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
        BindPath::HomeSubdir(value) => {
            args.push(Arg::HomeSubdir(value.clone()));
            args.push(Arg::HomeSubdir(value.clone()));
        }
        BindPath::Pwd => {
            args.push(Arg::Pwd);
            args.push(Arg::Pwd);
        }
        BindPath::Literal(value) => {
            args.push(text(value.clone()));
            args.push(text(format!("{prefix}{value}")));
        }
        BindPath::Mapped { source, target } => {
            args.push(text(source.clone()));
            args.push(text(target.clone()));
        }
    }
}

fn add_parent_dirs(args: &mut Vec<Arg>, root: &Path, target_path: &str) {
    if target_path.starts_with("/dev/") {
        let Ok(relative) = Path::new(target_path).strip_prefix("/") else {
            return;
        };
        let parts: Vec<_> = relative.components().collect();
        let mut target = String::from("/dev");
        for part in parts.iter().skip(1).take(parts.len().saturating_sub(2)) {
            let std::path::Component::Normal(name) = part else {
                return;
            };
            target.push('/');
            target.push_str(&name.to_string_lossy());
            let exists_in_args = args.windows(2).any(|pair| {
                matches!(&pair[0], Arg::Text(flag) if flag == "--dir")
                    && matches!(&pair[1], Arg::Text(path) if path == &target)
            });
            if !exists_in_args {
                args.push(text("--dir"));
                args.push(text(target.clone()));
            }
        }
        return;
    }
    let Ok(relative) = Path::new(target_path).strip_prefix("/") else {
        return;
    };
    let parts: Vec<_> = relative.components().collect();
    if parts.is_empty() {
        return;
    }
    let mut host = root.to_path_buf();
    let mut target = String::from("/");
    for part in parts.iter().take(parts.len().saturating_sub(1)) {
        let std::path::Component::Normal(name) = part else {
            return;
        };
        host.push(name);
        target.push_str(&format!("{}/", name.to_string_lossy()));
        if !host.exists() {
            args.push(text("--dir"));
            args.push(text(target.trim_end_matches('/').to_string()));
        }
    }
}

/// The sandbox mounts for one entry point: a writable tmpfs root with the
/// image's system trees bound read-only, and the caller's home and cwd.
fn arguments(root: &Path, policy: &Policy) -> Vec<Arg> {
    let mut args = Vec::new();
    if policy.tmpfs_mb > 0 {
        args.push(text("--size"));
        args.push(text(
            policy.tmpfs_mb.saturating_mul(1024 * 1024).to_string(),
        ));
    }
    args.push(text("--tmpfs"));
    args.push(text("/"));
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
    for name in ["bin", "sbin", "lib", "lib64", "lib32", "libx32"] {
        let path = root.join(name);
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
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
            continue;
        }
        // The host may use a merged /usr layout; the container root still
        // needs the conventional top-level name for interpreters and loaders.
        if root.join("usr").join(name).is_dir() {
            args.push(text("--symlink"));
            args.push(text(format!("usr/{name}")));
            args.push(text(format!("/{name}")));
        }
    }
    for value in ["--dev", "/dev", "--proc", "/proc"] {
        args.push(text(value));
    }
    if policy.tmpfs_mb > 0 {
        args.push(text("--size"));
        args.push(text(
            policy.tmpfs_mb.saturating_mul(1024 * 1024).to_string(),
        ));
    }
    args.push(text("--tmpfs"));
    args.push(text("/dev/shm"));
    for directory in ["/tmp", "/var", "/run"] {
        if policy.tmpfs_mb > 0 {
            args.push(text("--size"));
            args.push(text(
                policy.tmpfs_mb.saturating_mul(1024 * 1024).to_string(),
            ));
        }
        args.push(text("--tmpfs"));
        args.push(text(directory));
    }
    // A package may ship files below /var. Keep that image tree visible while
    // leaving /tmp and /run as private runtime filesystems.
    let image_var = root.join("var");
    if std::fs::symlink_metadata(&image_var)
        .map(|meta| meta.file_type().is_dir())
        .unwrap_or(false)
    {
        bind(
            &mut args,
            "--bind",
            image_var.to_string_lossy().to_string(),
            "/var",
        );
    }
    // Package files live in the container and link back to it by absolute path.
    bind(
        &mut args,
        "--ro-bind",
        root.to_string_lossy().to_string(),
        root.to_string_lossy().to_string(),
    );
    for file in [
        "/etc/resolv.conf",
        "/etc/hosts",
        "/etc/nsswitch.conf",
        "/etc/passwd",
        "/etc/group",
    ] {
        let source = Path::new(file);
        if source.exists() && root.join(file.trim_start_matches('/')).exists() {
            bind(&mut args, "--ro-bind", file, file);
        }
    }
    if Path::new("/etc/ssl/certs").exists() && root.join("etc/ssl/certs").exists() {
        bind(&mut args, "--ro-bind", "/etc/ssl/certs", "/etc/ssl/certs");
    }
    for path in &policy.read {
        if policy.write.contains(path) {
            continue;
        }
        match path {
            BindPath::HomeSubdir(_) => {
                args.push(text("--dir"));
                args.push(Arg::Home);
            }
            BindPath::Literal(value) => add_parent_dirs(&mut args, root, value),
            BindPath::Mapped { target, .. } => add_parent_dirs(&mut args, root, target),
            _ => {}
        }
        bind_path(&mut args, "--ro-bind", path);
    }
    for path in &policy.write {
        match path {
            BindPath::HomeSubdir(_) => {
                args.push(text("--dir"));
                args.push(Arg::Home);
            }
            BindPath::Literal(value) => add_parent_dirs(&mut args, root, value),
            _ => {}
        }
        bind_path(&mut args, "--bind", path);
    }
    for path in &policy.host {
        if let BindPath::Literal(value) = path {
            add_parent_dirs(&mut args, root, &format!("/host{value}"));
        }
        bind_path_at(&mut args, "--ro-bind", path, "/host");
    }
    for device in &policy.devices {
        add_parent_dirs(&mut args, root, &device.path);
        bind(&mut args, "--dev-bind", &device.path, &device.path);
    }
    args.push(text("--clearenv"));
    args.push(text("--setenv"));
    args.push(text("PATH"));
    args.push(text(crate::container::env::PATH));
    for (name, value) in crate::container::env::preserved() {
        args.push(text("--setenv"));
        args.push(text(name));
        args.push(text(value));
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

/// The cgroup wrapper for aggregate container limits.
fn cgroup_prefix(policy: &Policy, user: bool) -> Result<String> {
    let mut settings = Vec::new();
    if policy.memory_max_mb > 0 {
        settings.push(format!("-p MemoryMax={}M", policy.memory_max_mb));
    }
    if policy.pids_max > 0 {
        settings.push(format!("-p TasksMax={}", policy.pids_max));
    }
    if settings.is_empty() {
        return Ok(String::new());
    }
    let Some(program) = crate::util::trusted_program("systemd-run") else {
        bail!(
            "systemd-run is required to enforce the container's aggregate memory and process limits"
        );
    };
    let user = if user { "--user " } else { "" };
    Ok(format!(
        "{} {user}--scope --quiet --expand-environment=no {} -- ",
        shell_quote(&program.to_string_lossy()),
        settings.join(" ")
    ))
}

/// The per-process limits applied to every container entry.
fn limit_prefix(policy: &Policy) -> Result<String> {
    let mut limits = Vec::new();
    if policy.memory_max_mb > 0 {
        limits.push(format!(
            "--as={}",
            policy.memory_max_mb.saturating_mul(1024 * 1024)
        ));
    }
    if policy.cpu_seconds > 0 {
        limits.push(format!("--cpu={}", policy.cpu_seconds));
    }
    if limits.is_empty() {
        return Ok(String::new());
    }
    let program = crate::util::trusted_program("prlimit").ok_or_else(|| {
        anyhow::anyhow!("prlimit is required to enforce container resource limits")
    })?;
    Ok(format!(
        "{} {} -- ",
        shell_quote(&program.to_string_lossy()),
        limits.join(" ")
    ))
}

fn validate_root_layout(root: &Path) -> Result<()> {
    for dir in ["usr", "etc", "opt", "srv"] {
        let path = root.join(dir);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!("container root has a symlinked /{dir}")
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("inspecting container root /{dir}"))
            }
        }
    }
    Ok(())
}

/// The launcher script for one entry point.
pub(crate) fn script(
    container: &str,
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
        .ok_or_else(|| anyhow::anyhow!("bubblewrap is required to launch a container"))?;
    let root_text = root.to_string_lossy().to_string();
    for value in [root_text.as_str(), bwrap.as_str(), target, pkg, container] {
        if value.contains('\n') || value.contains('\r') || value.contains('\0') {
            bail!("a launcher value contains a line break or NUL byte");
        }
    }
    validate_root_layout(root)?;
    let args = arguments(root, policy);
    for arg in &args {
        if let Arg::Text(value) = arg {
            if value.contains('\n') || value.contains('\r') || value.contains('\0') {
                bail!("a launcher argument contains a line break or NUL byte");
            }
        }
    }
    let rendered: Vec<String> = args.iter().map(Arg::render).collect();
    let home_bound = policy
        .write
        .iter()
        .chain(policy.read.iter())
        .any(|path| matches!(path, BindPath::HomeSubdir(_)));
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
        guard.push_str(&format!(
            "; do\n  case \"$value\" in\n    /|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|/run|/run/*|/etc|/etc/*|/usr|/usr/*|/boot|/boot/*|/root|/root/*|/var|{var}|{var}/*|/var/lib/portalis|/var/lib/portalis/*|/var/db/portalis|/var/db/portalis/*|/var/log/portalis|/var/log/portalis/*)\n      echo \"moirse: refusing to bind $value\" >&2\n      exit 1\n      ;;\n  esac\ndone\n",
            var = crate::paths::VAR_ROOT
        ));
        let mut missing = Vec::new();
        if home_bound {
            missing.push("-z \"$home\"");
        }
        if pwd_bound {
            missing.push("-z \"$pwd\"");
        }
        guard.push_str(&format!(
            "if [ {} ]; then\n  echo \"moirse: HOME and PWD must be set for this policy\" >&2\n  exit 1\nfi\n",
            missing.join(" ] || [ ")
        ));
    }
    let cgroup_user = cgroup_prefix(policy, true)?;
    let cgroup_system = cgroup_prefix(policy, false)?;
    let limit = limit_prefix(policy)?;
    let rendered = rendered.join(" \\\n  ");
    let launch = if cgroup_user.is_empty() {
        format!("exec {limit}\"$bwrap\" \\\n  {rendered} \\\n  -- \"$target\" \"$@\"\n")
    } else {
        format!(
            "if [ \"$(id -u)\" -eq 0 ]; then\n  exec {cgroup_system}{limit}\"$bwrap\" \\\n  {rendered} \\\n  -- \"$target\" \"$@\"\nelse\n  exec {cgroup_user}{limit}\"$bwrap\" \\\n  {rendered} \\\n  -- \"$target\" \"$@\"\nfi\n"
        )
    };
    Ok(format!(
        "#!/bin/sh\n# moirse launcher for {pkg} in container {container}; reinstall to refresh\n# portalis-container-id={container}\n# bwrap runs -- \"$target\" \"$@\"\nset -eu\n\
         root={root}\nbwrap={bwrap}\ntarget={target}\n{guard}\n{launch}",
        root = shell_quote(&root_text),
        bwrap = shell_quote(&bwrap),
        target = shell_quote(target),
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
        assert!(args.windows(4).any(|w| {
            w == [
                "'--size'".to_string(),
                format!("'{}'", 256u64 * 1024 * 1024),
                "'--tmpfs'".to_string(),
                "'/'".to_string(),
            ]
        }));
        assert!(args.windows(3).any(|w| w
            == [
                "'--ro-bind'".to_string(),
                format!("'{}'", dir.path().join("usr").display()),
                "'/usr'".to_string()
            ]));
        assert!(args.iter().any(|a| a == "'--symlink'"));
        assert!(!args.iter().any(|a| a == "\"$PWD\""));
        assert!(!args
            .windows(3)
            .any(|w| { w[0] == "'--bind'" && w[1] == "\"$HOME\"" && w[2] == "\"$HOME\"" }));
        assert!(args.iter().any(|a| a == "'--unshare-net'"));
    }

    #[test]
    fn image_var_is_visible_after_the_tmpfs_stage() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("usr")).expect("usr");
        std::fs::create_dir_all(dir.path().join("var/lib/app")).expect("var");
        let args: Vec<String> = arguments(dir.path(), &Policy::default())
            .iter()
            .map(Arg::render)
            .collect();
        assert!(args.windows(3).any(|w| w
            == [
                "'--bind'".to_string(),
                format!("'{}'", dir.path().join("var").display()),
                "'/var'".to_string()
            ]));
    }

    #[test]
    fn a_symlinked_image_var_is_not_bound() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("usr")).expect("usr");
        std::os::unix::fs::symlink("/etc", dir.path().join("var")).expect("symlink");
        let args: Vec<String> = arguments(dir.path(), &Policy::default())
            .iter()
            .map(Arg::render)
            .collect();
        assert!(!args.windows(3).any(|w| {
            w[0] == "'--bind'"
                && w[1] == format!("'{}'", dir.path().join("var").display())
                && w[2] == "'/var'"
        }));
    }

    #[test]
    fn tmpfs_and_resource_limits_are_rendered() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("usr")).expect("usr");
        let policy = Policy {
            tmpfs_mb: 64,
            memory_max_mb: 256,
            cpu_seconds: 30,
            pids_max: 64,
            ..Policy::default()
        };
        let args: Vec<String> = arguments(dir.path(), &policy)
            .iter()
            .map(Arg::render)
            .collect();
        assert!(args.windows(4).any(|w| w
            == [
                "'--size'".to_string(),
                format!("'{}'", 64u64 * 1024 * 1024),
                "'--tmpfs'".to_string(),
                "'/tmp'".to_string()
            ]));
        let text = script("work", "tool", dir.path(), "/usr/bin/tool", &policy).expect("script");
        assert!(text.contains("--as=268435456"), "{text}");
        assert!(text.contains("--cpu=30"), "{text}");
        assert!(text.contains("MemoryMax=256M"), "{text}");
        assert!(text.contains("TasksMax=64"), "{text}");
        assert!(text.contains("systemd-run"), "{text}");
        assert!(!text.contains("--nproc"), "{text}");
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
        let root = std::path::Path::new("/var/portalis/containers/work");
        let open = Policy {
            network: true,
            write: vec![BindPath::HomeSubdir("Downloads".into()), BindPath::Pwd],
            ..Policy::default()
        };
        let text = script("work", "curl", root, "/usr/bin/curl", &open).expect("script");
        assert!(text.contains("-- \"$target\" \"$@\""));
        assert!(text.contains("'--tmpfs'"));
        assert!(text.contains("refusing to bind"));
        assert!(text.contains("$(id -u)"));
        assert!(text.contains("--user"));
        assert!(!text.contains("--unshare-net"));
        let closed = Policy {
            network: false,
            ..Policy::default()
        };
        let text = script("work", "curl", root, "/usr/bin/curl", &closed).expect("script");
        assert!(text.contains("'--unshare-net'"));
        assert!(!text.contains("refusing to bind"));
        assert!(script("work", "x", root, "bin/x", &Policy::default()).is_err());
    }

    #[test]
    fn shell_literals_escape_single_quotes_in_custom_paths() {
        assert_eq!(shell_quote("/tmp/a'b"), "'/tmp/a'\\''b'");
    }

    #[test]
    fn refuses_a_symlinked_system_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("usr")).expect("usr");
        std::os::unix::fs::symlink("/", dir.path().join("etc")).expect("etc");
        let error = script(
            "work",
            "tool",
            dir.path(),
            "/usr/bin/tool",
            &Policy::default(),
        )
        .expect_err("a symlinked /etc was accepted");
        assert!(format!("{error:#}").contains("symlinked /etc"));
    }
}
