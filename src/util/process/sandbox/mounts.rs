//! bwrap namespaces, mounts and the workspace directory.
use anyhow::Result;
use std::path::Path;

use crate::util::bwrap;
use crate::util::sandbox::{read_only_view, SandboxPolicy, BUILD_ROOT, DEPS_ROOT};

use super::prepare_workspace_dir;

pub(super) fn namespace_arguments(policy: Option<&SandboxPolicy>) -> Vec<String> {
    let mut sandbox: Vec<String> = vec![
        "--die-with-parent".into(),
        "--new-session".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--unshare-user".into(),
        "--unshare-pid".into(),
        "--unshare-ipc".into(),
        "--unshare-uts".into(),
        "--unshare-cgroup-try".into(),
    ];
    if !policy.map(|p| p.network).unwrap_or(false) {
        sandbox.push("--unshare-net".into());
    }
    sandbox
}

fn host_mounts() -> Vec<String> {
    let mut bind: Vec<String> = Vec::new();
    for (host, inside) in read_only_view() {
        bwrap::ro_bind(&mut bind, host, inside);
    }
    bind
}

fn policy_mounts(policy: Option<&SandboxPolicy>) -> Vec<String> {
    let mut bind: Vec<String> = Vec::new();
    if let Some(policy) = policy {
        if !policy.deps.is_empty() {
            bwrap::tmpfs(&mut bind, DEPS_ROOT);
            for (name, store) in &policy.deps {
                bwrap::ro_bind(
                    &mut bind,
                    store.to_string_lossy().into_owned(),
                    format!("{DEPS_ROOT}/{name}"),
                );
            }
        }
        for path in &policy.read {
            if std::path::Path::new(path).exists() {
                bwrap::ro_bind(&mut bind, path.clone(), path.clone());
            }
        }
    }
    bind
}

fn path_mounts() -> Vec<String> {
    let mut bind: Vec<String> = Vec::new();
    if std::path::Path::new(crate::paths::ETC_DIR).exists() {
        bwrap::tmpfs(&mut bind, crate::paths::ETC_DIR);
    }
    for hidden in ["root", "home", "portalis", "var/portalis", "usr/portalis"] {
        let hidden = format!("/{hidden}");
        if std::path::Path::new(&hidden).exists() {
            bwrap::tmpfs(&mut bind, hidden);
        }
    }
    for secret in ["/etc/shadow", "/etc/gshadow"] {
        if std::path::Path::new(secret).exists() {
            bwrap::ro_bind(&mut bind, "/dev/null", secret);
        }
    }
    bind
}

pub(super) fn mount_arguments(policy: Option<&SandboxPolicy>) -> Vec<String> {
    let mut bind = host_mounts();
    bind.extend(policy_mounts(policy));
    bwrap::dev(&mut bind, "/dev");
    bwrap::proc(&mut bind, "/proc");
    bwrap::tmpfs(&mut bind, "/tmp");
    bwrap::tmpfs(&mut bind, "/dev/shm");
    bind.extend(path_mounts());
    bind
}

pub(super) fn workspace_arguments(
    cwd: &Path,
    policy: Option<&SandboxPolicy>,
    effective_uid: Option<(u32, u32)>,
) -> Result<Vec<String>> {
    let workspace = policy.and_then(|policy| policy.workspace.as_deref());
    let (root, virtual_cwd, virtual_root) = match workspace.and_then(|workspace| {
        cwd.strip_prefix(workspace)
            .ok()
            .map(|relative| (workspace, relative))
    }) {
        Some((workspace, relative)) => {
            let relative = relative.to_string_lossy();
            let virtual_cwd = if relative.is_empty() {
                BUILD_ROOT.to_string()
            } else {
                format!("{BUILD_ROOT}/{relative}")
            };
            (workspace.to_path_buf(), virtual_cwd, true)
        }
        None => (cwd.to_path_buf(), cwd.to_string_lossy().to_string(), false),
    };
    let root_text = root.to_string_lossy().to_string();
    let mut sandbox = Vec::new();
    bwrap::bind(
        &mut sandbox,
        root_text.clone(),
        if virtual_root {
            BUILD_ROOT.to_string()
        } else {
            root_text.clone()
        },
    );
    bwrap::chdir(&mut sandbox, virtual_cwd.clone());
    if let Some(policy) = policy {
        for path in &policy.writable {
            bwrap::bind(&mut sandbox, path.clone(), path.clone());
        }
    }
    let base = if virtual_root { root.as_path() } else { cwd };
    let tmp = base.join(".tmp");
    prepare_workspace_dir(&tmp, effective_uid)?;
    bwrap::setenv(
        &mut sandbox,
        "TMPDIR",
        if virtual_root {
            format!("{BUILD_ROOT}/.tmp")
        } else {
            tmp.to_string_lossy().to_string()
        },
    );
    let home = base.join(".home");
    prepare_workspace_dir(&home, effective_uid)?;
    bwrap::setenv(
        &mut sandbox,
        "HOME",
        if virtual_root {
            format!("{BUILD_ROOT}/.home")
        } else {
            home.to_string_lossy().to_string()
        },
    );
    sandbox.push("--".into());
    Ok(sandbox)
}

