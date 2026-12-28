//! User-container launch.

use crate::config::absolute;
use crate::protection;
use crate::protocol;
use crate::record::{self, PstratumConfig};
use crate::store_manifest;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use super::conflicts::{
    host_path_target_conflicts, overlaps_portalis_data, resolve_target,
    runtime_dir_target_conflicts,
};
use super::supervise::supervise_child;

pub(crate) fn run_user_container(
    config: &PstratumConfig,
    target: &str,
    args: &[String],
) -> Result<i32> {
    use super::super::isolation::{BindMount, Isolation, IsolationConfig, RootfsSpec};
    use std::ffi::OsString;
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::process::CommandExt;

    let root = absolute(&config.root, "store root")?;
    let root = fs::canonicalize(&root)
        .with_context(|| format!("resolving store root {}", root.display()))?;
    let (_executable, relative) = resolve_target(&root, target)?;
    let metadata = store_manifest::execution_metadata(&root, &relative)?;
    if metadata
        .as_ref()
        .is_some_and(store_manifest::ExecutionMetadata::has_privilege)
    {
        bail!("privileged store targets cannot run in user containers: {target}");
    }
    let state_root = record::runtime_state_dir(&root)
        .ok_or_else(|| anyhow::anyhow!("cannot locate user data directory for container state"))?;
    let portalis_root = state_root
        .parent()
        .ok_or_else(|| anyhow::anyhow!("cannot locate user data directory for container state"))?
        .to_path_buf();
    let state_dir = portalis_root.join("containers");
    let user_home = portalis_root
        .parent()
        .ok_or_else(|| anyhow::anyhow!("cannot locate user home directory for container state"))?;
    let legacy_key = record::store_view_key(&root);
    let key = root
        .parent()
        .and_then(|parent| parent.file_name())
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty() && *name != "." && *name != "..")
        .map(str::to_owned)
        .unwrap_or_else(|| legacy_key.clone());
    let app_dir = state_dir.join(&key);
    let home = app_dir.join("home");
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(&state_dir)
        .with_context(|| format!("creating container directory {}", state_dir.display()))?;
    builder
        .create(&app_dir)
        .with_context(|| format!("creating container directory {}", app_dir.display()))?;
    if matches!(config.permissions.home, protocol::HomeAccess::Private) && !home.exists() {
        let legacy_home = state_dir.join(&legacy_key).join("home");
        if legacy_home.is_dir() {
            fs::rename(&legacy_home, &home)
                .with_context(|| format!("migrating container home {}", legacy_home.display()))?;
        } else {
            builder
                .create(&home)
                .with_context(|| format!("creating container home {}", home.display()))?;
        }
    }

    let mut binds = Vec::new();
    let mut top_level: Vec<(String, PathBuf)> = Vec::new();
    for entry in
        fs::read_dir(&root).with_context(|| format!("reading store root {}", root.display()))?
    {
        let entry =
            entry.with_context(|| format!("reading store root entry in {}", root.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "manifest.json"
            || name == ".portalis-runtime.json"
            || matches!(
                name.as_str(),
                "bin" | "sbin" | "lib" | "lib64" | "proc" | "sys" | "dev" | "tmp" | "home" | "run"
            )
        {
            continue;
        }
        let source = entry.path();
        let resolved = match fs::canonicalize(&source) {
            Ok(resolved) if resolved.starts_with(&root) => resolved,
            _ => continue,
        };
        top_level.push((name, resolved));
    }
    top_level.sort_by(|(left, _), (right, _)| left.cmp(right));
    for (name, source) in top_level {
        match fs::metadata(&source) {
            Ok(metadata) if metadata.is_dir() || metadata.is_file() => {}
            _ => continue,
        }
        binds.push(BindMount {
            source,
            target: format!("/{name}"),
            readonly: true,
        });
    }
    for name in ["null", "zero", "full", "random", "urandom"] {
        let source = PathBuf::from("/dev").join(name);
        if source.exists() {
            binds.push(BindMount {
                source,
                target: format!("/dev/{name}"),
                readonly: false,
            });
        }
    }
    let (home_source, home_readonly) = match config.permissions.home {
        protocol::HomeAccess::Private => (home, false),
        protocol::HomeAccess::HostReadOnly => {
            let mask_dir = app_dir.join("portalis-mask");
            let mut mask_builder = fs::DirBuilder::new();
            mask_builder.recursive(true).mode(0o700);
            mask_builder
                .create(&mask_dir)
                .with_context(|| format!("creating mask directory {}", mask_dir.display()))?;
            binds.push(BindMount {
                source: mask_dir,
                target: "/home/user/.portalis".to_string(),
                readonly: true,
            });
            (user_home.to_path_buf(), true)
        }
        protocol::HomeAccess::HostReadWrite => {
            let mask_dir = app_dir.join("portalis-mask");
            let mut mask_builder = fs::DirBuilder::new();
            mask_builder.recursive(true).mode(0o700);
            mask_builder
                .create(&mask_dir)
                .with_context(|| format!("creating mask directory {}", mask_dir.display()))?;
            binds.push(BindMount {
                source: mask_dir,
                target: "/home/user/.portalis".to_string(),
                readonly: true,
            });
            (user_home.to_path_buf(), false)
        }
    };
    binds.push(BindMount {
        source: home_source,
        target: "/home/user".to_string(),
        readonly: home_readonly,
    });

    let mut runtime_dir: Option<PathBuf> = None;
    if config.permissions.runtime_dir {
        let candidate = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|value| Path::new(value).is_absolute())
            .map(PathBuf::from)
            .filter(|path| path.is_dir())
            .or_else(|| {
                let fallback = PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() }));
                fallback.is_dir().then_some(fallback)
            })
            .and_then(|path| match fs::canonicalize(&path) {
                Ok(canonical) if canonical.is_dir() => Some(canonical),
                _ => None,
            });
        match candidate {
            Some(dir) => {
                if runtime_dir_target_conflicts(&dir) {
                    bail!(
                        "XDG_RUNTIME_DIR path conflicts with container rootfs: {}",
                        dir.display()
                    );
                }
                binds.push(BindMount {
                    source: dir.clone(),
                    target: dir.display().to_string(),
                    readonly: false,
                });
                runtime_dir = Some(dir);
            }
            None => eprintln!(
                "portalis: runtime directory unavailable; continuing without XDG_RUNTIME_DIR"
            ),
        }
    }

    for grant in &config.permissions.host_paths {
        let source = absolute(&grant.source, "host path source")?;
        let target = absolute(&grant.target, "host path target")?;
        if target == Path::new("/") {
            bail!(
                "host path target cannot be the container root: {}",
                grant.target
            );
        }
        if host_path_target_conflicts(&target) {
            bail!(
                "host path target would overwrite a container rootfs directory: {}",
                grant.target
            );
        }
        let canonical = fs::canonicalize(&source)
            .with_context(|| format!("resolving host path {}", source.display()))?;
        if overlaps_portalis_data(&canonical, &portalis_root) {
            bail!(
                "host path {} would expose Portalis internal data: {}",
                source.display(),
                portalis_root.display()
            );
        }
        let source_metadata = fs::metadata(&canonical)
            .with_context(|| format!("reading host path {}", canonical.display()))?;
        if !source_metadata.is_dir() && !source_metadata.is_file() {
            bail!(
                "host path {} is neither a directory nor a regular file",
                source.display()
            );
        }
        if grant.writable {
            let inside_home = canonical.starts_with(user_home);
            let inside_runtime = runtime_dir
                .as_ref()
                .is_some_and(|dir| canonical.starts_with(dir));
            if !inside_home && !inside_runtime {
                bail!(
                    "writable host path {} must live inside the user home or runtime directory",
                    source.display()
                );
            }
        }
        binds.push(BindMount {
            source: canonical,
            target: target.display().to_string(),
            readonly: !grant.writable,
        });
    }

    let spec = RootfsSpec {
        parent: state_dir.clone(),
        binds,
        tmpfs: vec![("/tmp".to_string(), "mode=1777".to_string())],
        dirs: vec!["/home/user".to_string()],
        proc: vec!["/proc".to_string()],
        dev: false,
        symlinks: vec![
            ("/bin".to_string(), "usr/bin".to_string()),
            ("/sbin".to_string(), "usr/sbin".to_string()),
            ("/lib".to_string(), "usr/lib".to_string()),
            ("/lib64".to_string(), "usr/lib64".to_string()),
        ],
    };
    let isolation = Isolation::create(IsolationConfig::rootfs(spec, config.network, true))?;

    let args_os: Vec<OsString> = args.iter().map(OsString::from).collect();
    let mut command = isolation.command(Path::new(&relative), &args_os)?;
    command.arg0(target);
    command.env("HOME", "/home/user");
    command.env("USER", "user");
    command.env("LOGNAME", "user");
    command.env(
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    );
    match runtime_dir {
        Some(dir) => {
            command.env("XDG_RUNTIME_DIR", dir);
        }
        None => {
            command.env_remove("XDG_RUNTIME_DIR");
        }
    }
    protection::sanitize_environment(&mut command);
    command.env("TMPDIR", "/tmp");

    let child = command.spawn().map_err(|error| {
        anyhow::anyhow!(
            "{}",
            crate::lsm::explain_failure(&format!("spawning {target}"), &error)
        )
    })?;
    let child_pid = child.id();
    let code = supervise_child(&root, target, child_pid, vec!["user-container".to_string()])?;
    drop(child);
    isolation.destroy()?;
    Ok(code)
}
