use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::paths::Paths;

const LEGACY_LAUNCHER_MAGIC: &[u8] = b"#!/bin/sh\n# moirse launcher for ";
pub(crate) const CONTAINER_LAUNCHER_MAGIC: &[u8] = b"#!/bin/sh\n# moirse container launcher for ";

pub(crate) fn is_legacy_launcher(path: &Path) -> bool {
    use std::io::Read;
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(mut file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
    else {
        return false;
    };
    let mut prefix = [0u8; LEGACY_LAUNCHER_MAGIC.len()];
    match file.read_exact(&mut prefix) {
        Ok(()) => prefix == LEGACY_LAUNCHER_MAGIC,
        Err(_) => false,
    }
}

pub(crate) fn read_container_launcher(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let Ok(meta) = fs::symlink_metadata(path) else {
        return None;
    };
    if !meta.is_file() {
        return None;
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let mut buffer = vec![0u8; 64 * 1024];
    let count = file.read(&mut buffer).ok()?;
    buffer.truncate(count);
    if buffer.starts_with(CONTAINER_LAUNCHER_MAGIC) {
        Some(buffer)
    } else {
        None
    }
}

pub(crate) fn is_container_launcher(path: &Path) -> bool {
    read_container_launcher(path).is_some()
}

pub(crate) fn write_container_launcher(path: &Path, content: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let parent = path
        .parent()
        .with_context(|| format!("resolving parent of {}", path.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    let file = tempfile::Builder::new()
        .prefix(".portalis-launcher.")
        .tempfile_in(parent)
        .with_context(|| format!("creating temporary launcher next to {}", path.display()))?;
    let mut file = file;
    file.write_all(content)
        .with_context(|| format!("writing launcher for {}", path.display()))?;
    file.as_file()
        .sync_all()
        .with_context(|| format!("flushing launcher for {}", path.display()))?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o755))
        .with_context(|| format!("setting the mode of {}", path.display()))?;
    file.persist(path)
        .with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn sanitize_label(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { '_' } else { c })
        .collect()
}

pub(crate) fn user_container_launcher(
    paths: &Paths,
    command_path: &Path,
    command_name: &str,
) -> Result<Vec<u8>> {
    use std::path::Component;
    let command_name = sanitize_label(command_name);
    let stores_canon = fs::canonicalize(paths.stores_dir())
        .with_context(|| format!("canonicalizing {}", paths.stores_dir().display()))?;
    let command_canon = fs::canonicalize(command_path)
        .with_context(|| format!("canonicalizing {}", command_path.display()))?;
    let rel = command_canon.strip_prefix(&stores_canon).with_context(|| {
        format!(
            "store command {} is not under {}",
            command_canon.display(),
            stores_canon.display()
        )
    })?;
    let mut components = rel.components();
    let Some(Component::Normal(name)) = components.next() else {
        bail!(
            "store command {} does not resolve to a package path under the store",
            command_path.display()
        );
    };
    let Some(Component::Normal(store_dir)) = components.next() else {
        bail!(
            "store command {} does not resolve to a package path under the store",
            command_path.display()
        );
    };
    let store_root = stores_canon.join(name).join(store_dir);
    let mut target = String::from("/");
    let mut remainder = false;
    for component in components {
        let Component::Normal(part) = component else {
            bail!(
                "store command {} has a non-normal path component",
                command_path.display()
            );
        };
        if remainder {
            target.push('/');
        }
        target.push_str(&part.to_string_lossy());
        remainder = true;
    }
    if !remainder {
        bail!(
            "store command {} has no container target path",
            command_path.display()
        );
    }
    let manifest_path = store_root.join("manifest.json");
    let runtime = match fs::symlink_metadata(&manifest_path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::store::layout::RuntimePolicy::default()
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspecting store manifest {}", manifest_path.display()));
        }
        Ok(_) => crate::store::layout::read_runtime_policy(&manifest_path)?,
    };
    let store_root_str = store_root.to_string_lossy();
    let config = serde_json::to_string(&serde_json::json!({
        "protocol": 1,
        "root": store_root_str.as_ref(),
        "target": target.as_str(),
        "mode": "user_container",
        "network": runtime.network,
        "home": runtime.permissions.home,
        "host_paths": runtime.permissions.host_paths,
        "runtime_dir": runtime.permissions.runtime_dir,
    }))
    .context("serializing container launcher config")?;
    let store_root_file = sanitize_label(
        &store_root
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default(),
    );
    let script = format!(
        r####"{CONTAINER_LAUNCHER}{command_name}
# portalis-store-id={store_root_file}
set -eu
export PORTALIS_ROOT={root}
refuse_pstratum() {{
  echo "portalis: refusing untrusted pstratum override" >&2
  exit 126
}}
if [ -n "${{PORTALIS_PSTRATUM:-}}" ]; then
  pstratum="$PORTALIS_PSTRATUM"
  if [ ! -f "$pstratum" ] || [ -L "$pstratum" ]; then
    refuse_pstratum
  fi
  if [ "$(stat -c %u "$pstratum")" -ne "$(id -u)" ]; then
    refuse_pstratum
  fi
  if [ $(( 0x$(stat -c %f "$pstratum") & 0x12 )) -ne 0 ]; then
    refuse_pstratum
  fi
else
  pstratum="$HOME/.portalis/runtime/pstratum"
fi
if [ ! -x "$pstratum" ]; then
  echo "portalis: cannot find pstratum runtime" >&2
  exit 126
fi
exec 3<<'PORTALIS_PSTRATUM_CONFIG'
{config}
PORTALIS_PSTRATUM_CONFIG
exec "$pstratum" /dev/fd/3 -- {target} "$@"
"####,
        CONTAINER_LAUNCHER = String::from_utf8_lossy(CONTAINER_LAUNCHER_MAGIC),
        root = shell_quote(&paths.root.to_string_lossy()),
        target = shell_quote(&target),
    );
    Ok(script.into_bytes())
}
