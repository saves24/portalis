//! bwrap namespaces, mounts and the workspace directory.
use anyhow::Result;
use std::path::Path;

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
        bind.push("--ro-bind".into());
        bind.push(host);
        bind.push(inside);
    }
    bind
}

fn policy_mounts(policy: Option<&SandboxPolicy>) -> Vec<String> {
    let mut bind: Vec<String> = Vec::new();
    if let Some(policy) = policy {
        if !policy.deps.is_empty() {
            bind.push("--tmpfs".into());
            bind.push(DEPS_ROOT.into());
            for (name, store) in &policy.deps {
                bind.push("--ro-bind".into());
                bind.push(store.to_string_lossy().into_owned());
                bind.push(format!("{DEPS_ROOT}/{name}"));
            }
        }
        for path in &policy.read {
            if std::path::Path::new(path).exists() {
                bind.push("--ro-bind".into());
                bind.push(path.clone());
                bind.push(path.clone());
            }
        }
    }
    bind
}

fn path_mounts(store: &str) -> Vec<String> {
    let mut bind: Vec<String> = Vec::new();
    if std::path::Path::new(store).exists() {
        bind.push("--ro-bind".into());
        bind.push(store.to_string());
        bind.push(store.to_string());
    }
    if std::path::Path::new(crate::paths::ETC_DIR).exists() {
        bind.push("--tmpfs".into());
        bind.push(crate::paths::ETC_DIR.into());
    }
    for hidden in ["root", "home", "var/lib/portalis"] {
        let hidden = format!("/{hidden}");
        if std::path::Path::new(&hidden).exists() {
            bind.push("--tmpfs".into());
            bind.push(hidden);
        }
    }
    for secret in ["/etc/shadow", "/etc/gshadow"] {
        if std::path::Path::new(secret).exists() {
            bind.push("--ro-bind".into());
            bind.push("/dev/null".into());
            bind.push(secret.into());
        }
    }
    bind
}

pub(super) fn mount_arguments(policy: Option<&SandboxPolicy>) -> Vec<String> {
    let store_path = policy
        .and_then(|policy| policy.store.as_ref())
        .cloned()
        .unwrap_or_else(|| crate::paths::Paths::new().store());
    let store = store_path.to_string_lossy().to_string();

    let mut bind = host_mounts();
    bind.extend(policy_mounts(policy));
    for value in [
        "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/dev/shm",
    ] {
        bind.push(value.into());
    }
    bind.extend(path_mounts(&store));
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
    let mut sandbox = vec![
        "--bind".to_string(),
        root_text.clone(),
        if virtual_root {
            BUILD_ROOT.to_string()
        } else {
            root_text.clone()
        },
        "--chdir".to_string(),
        virtual_cwd.clone(),
    ];
    if let Some(policy) = policy {
        for path in &policy.writable {
            sandbox.push("--bind".into());
            sandbox.push(path.clone());
            sandbox.push(path.clone());
        }
    }
    let base = if virtual_root { root.as_path() } else { cwd };
    let tmp = base.join(".tmp");
    prepare_workspace_dir(&tmp, effective_uid)?;
    sandbox.push("--setenv".into());
    sandbox.push("TMPDIR".into());
    sandbox.push(if virtual_root {
        format!("{BUILD_ROOT}/.tmp")
    } else {
        tmp.to_string_lossy().to_string()
    });
    let home = base.join(".home");
    prepare_workspace_dir(&home, effective_uid)?;
    sandbox.push("--setenv".into());
    sandbox.push("HOME".into());
    sandbox.push(if virtual_root {
        format!("{BUILD_ROOT}/.home")
    } else {
        home.to_string_lossy().to_string()
    });
    sandbox.push("--".into());
    Ok(sandbox)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_workspace_is_mounted_at_a_stable_root() {
        let root = tempfile::tempdir().expect("tempdir");
        let work = root.path().join("work");
        let source = work.join("src");
        std::fs::create_dir_all(&source).expect("source dir");
        let policy = SandboxPolicy {
            network: false,
            writable: vec![work.to_string_lossy().into_owned()],
            read: Vec::new(),
            deps: Vec::new(),
            workspace: Some(work.clone()),
            store: None,
        };
        let arguments = workspace_arguments(&source, Some(&policy), None).expect("arguments");
        let work_text = work.to_string_lossy().to_string();
        assert!(
            arguments.iter().any(|value| value == &work_text),
            "{arguments:?}"
        );
        assert!(
            arguments.iter().any(|value| value == "/build"),
            "{arguments:?}"
        );
        assert!(
            arguments.iter().any(|value| value == "/build/src"),
            "{arguments:?}"
        );
    }
}
