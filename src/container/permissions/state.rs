use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

use super::devices::{device_nodes, is_capture_pcm, temperature_files, validate_device_path};
use super::{Spec, SPECS};
use crate::container::permission_data::{PathAccess, PermissionSet};
use crate::container::policy::{BindPath, DeviceBind, Policy};

impl PermissionSet {
    pub(crate) fn is_known(id: &str) -> bool {
        SPECS.iter().any(|spec| spec.id == id)
    }

    pub(crate) fn categories() -> Vec<&'static str> {
        let mut categories = Vec::new();
        for spec in SPECS {
            if !categories.contains(&spec.category) {
                categories.push(spec.category);
            }
        }
        if !categories.contains(&"host") {
            categories.push("host");
        }
        categories
    }

    pub(crate) fn get(&self, id: &str) -> Result<bool> {
        if !Self::is_known(id) {
            bail!("unknown permission: {id}");
        }
        Ok(*self.states.get(id).unwrap_or(&false))
    }

    pub(crate) fn set(&mut self, id: &str, enabled: bool) -> Result<()> {
        if !Self::is_known(id) {
            bail!("unknown permission: {id}");
        }
        if id == "devices.input" && enabled {
            bail!(
                "devices.input grants broad keyboard and mouse access; grant a specific event device with `permissions device` instead"
            );
        }
        if enabled {
            self.states.insert(id.to_string(), true);
        } else {
            self.states.remove(id);
        }
        Ok(())
    }

    pub(crate) fn set_category(&mut self, category: &str, enabled: bool) -> Result<()> {
        if category == "host" {
            if !enabled {
                self.host_paths.clear();
            }
            if enabled {
                bail!("host category has no default paths; grant one explicitly with hostpath");
            }
            return Ok(());
        }
        let specs: Vec<&Spec> = SPECS
            .iter()
            .filter(|spec| spec.category == category)
            .collect();
        if specs.is_empty() {
            bail!("unknown permission category: {category}");
        }
        for spec in specs {
            self.set(spec.id, enabled)?;
        }
        if category == "filesystem" && !enabled {
            self.paths.clear();
        }
        if category == "devices" && !enabled {
            self.device_nodes.clear();
        }
        Ok(())
    }

    pub(crate) fn category_state(&self, category: &str) -> Result<&'static str> {
        if category == "host" {
            return Ok(if self.host_paths.is_empty() {
                "off"
            } else {
                "on"
            });
        }
        let specs: Vec<&Spec> = SPECS
            .iter()
            .filter(|spec| spec.category == category)
            .collect();
        if specs.is_empty() {
            bail!("unknown permission category: {category}");
        }
        let mut enabled = specs
            .iter()
            .filter(|spec| self.states.get(spec.id).copied().unwrap_or(false))
            .count();
        let mut total = specs.len();
        if category == "filesystem" {
            enabled += self.paths.len();
            total += self.paths.len();
        }
        if category == "devices" {
            enabled += self.device_nodes.len();
            total += self.device_nodes.len();
        }
        Ok(match enabled {
            0 => "off",
            count if count == total => "on",
            _ => "partial",
        })
    }

    pub(crate) fn list_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for category in Self::categories() {
            let label = self.category_state(category).unwrap_or("off");
            lines.push(format!("{category:<12} {label}"));
            for spec in SPECS.iter().filter(|spec| spec.category == category) {
                let marker = if self.states.get(spec.id).copied().unwrap_or(false) {
                    "on "
                } else {
                    "off"
                };
                lines.push(format!(
                    "  {marker:<4} {:<32} {} ({})",
                    spec.id, spec.description, spec.risk
                ));
            }
            if category == "filesystem" {
                for (path, access) in &self.paths {
                    let mode = match (access.read, access.write) {
                        (true, true) => "rw",
                        (true, false) => "read",
                        (false, true) => "rw",
                        (false, false) => "off",
                    };
                    lines.push(format!("  on   {:<32} {mode} {path}", "filesystem.custom"));
                }
            }
            if category == "host" {
                for path in &self.host_paths {
                    lines.push(format!("  on   {:<32} /host{path}", "host.path"));
                }
            }
            if category == "devices" {
                for (path, access) in &self.device_nodes {
                    let mode = match (access.read, access.write) {
                        (true, true) => "rw",
                        (true, false) => "read",
                        (false, true) => "rw",
                        (false, false) => "off",
                    };
                    lines.push(format!("  on   {:<32} {mode} {path}", "devices.node"));
                }
            }
        }
        lines
    }

    pub(crate) fn set_path(&mut self, path: &str, mode: &str) -> Result<()> {
        let path = validate_path(path)?;
        let (read, write) = match mode {
            "read" | "ro" => (true, false),
            "rw" => (true, true),
            _ => {
                bail!("path mode must be read or rw (the legacy mode `write` is now `rw`): {mode}")
            }
        };
        self.paths.insert(path, PathAccess { read, write });
        Ok(())
    }

    pub(crate) fn remove_path(&mut self, path: &str) -> Result<()> {
        let path = removal_key(path, false)?;
        self.paths.remove(&path);
        Ok(())
    }

    pub(crate) fn set_host_path(&mut self, path: &str) -> Result<()> {
        self.host_paths.insert(validate_path(path)?);
        Ok(())
    }

    pub(crate) fn remove_host_path(&mut self, path: &str) -> Result<()> {
        let path = removal_key(path, false)?;
        self.host_paths.remove(&path);
        Ok(())
    }

    pub(crate) fn set_device_node(&mut self, path: &str, mode: &str) -> Result<()> {
        use std::os::unix::fs::FileTypeExt;
        let path = validate_device_path(path)?;
        let metadata =
            fs::metadata(&path).with_context(|| format!("reading device node {path}"))?;
        if !metadata.file_type().is_char_device() && !metadata.file_type().is_block_device() {
            bail!("not a device node: {path}");
        }
        let (read, write) = match mode {
            "read" | "ro" => bail!(
                "read-only device access cannot be enforced safely; use rw and rely on the host device permissions"
            ),
            "rw" => (true, true),
            _ => bail!("device mode must be rw; read-only device access cannot be enforced: {mode}"),
        };
        self.device_nodes.insert(path, PathAccess { read, write });
        Ok(())
    }

    pub(crate) fn remove_device_node(&mut self, path: &str) -> Result<()> {
        let path = removal_key(path, true)?;
        self.device_nodes.remove(&path);
        Ok(())
    }

    /// Converts enabled leaves into the launcher policy.
    pub(crate) fn policy(&self) -> Result<Policy> {
        let mut policy = Policy {
            network: self.get("network.internet")?,
            ..Policy::default()
        };
        if self.get("filesystem.downloads.read")? {
            policy.read.push(BindPath::HomeSubdir("Downloads".into()));
        }
        if self.get("filesystem.downloads.write")? {
            policy.read.push(BindPath::HomeSubdir("Downloads".into()));
            policy.write.push(BindPath::HomeSubdir("Downloads".into()));
        }
        if self.get("filesystem.documents.read")? {
            policy.read.push(BindPath::HomeSubdir("Documents".into()));
        }
        if self.get("filesystem.documents.write")? {
            policy.read.push(BindPath::HomeSubdir("Documents".into()));
            policy.write.push(BindPath::HomeSubdir("Documents".into()));
        }
        if self.get("hardware.temperature.cpu")? {
            for (source, target) in temperature_files()? {
                policy.read.push(BindPath::Mapped { source, target });
            }
        }
        if self.get("hardware.model.board")? {
            for path in [
                "/sys/class/dmi/id/board_name",
                "/sys/class/dmi/id/product_name",
                "/sys/class/dmi/id/sys_vendor",
            ] {
                policy.read.push(BindPath::Literal(path.into()));
            }
        }
        if self.get("system.info.os_release")? {
            policy
                .read
                .push(BindPath::Literal("/etc/os-release".into()));
        }
        if self.get("devices.gpu")? {
            for path in device_nodes("/dev/dri", |name| name.starts_with("renderD"))? {
                policy.devices.push(DeviceBind { path });
            }
        }
        if self.get("devices.microphone")? {
            for path in device_nodes("/dev/snd", is_capture_pcm)? {
                policy.devices.push(DeviceBind { path });
            }
        }
        if self.get("devices.input")? {
            bail!(
                "devices.input grants broad keyboard and mouse access; grant a specific event device with `permissions device` instead"
            );
        }
        for (path, access) in &self.paths {
            if access.read || access.write {
                policy.read.push(BindPath::Literal(path.clone()));
            }
            if access.write {
                policy.write.push(BindPath::Literal(path.clone()));
            }
        }
        for path in &self.host_paths {
            policy.host.push(BindPath::Literal(path.clone()));
        }
        for (path, access) in &self.device_nodes {
            if !access.write {
                bail!(
                    "read-only device access for {path} cannot be enforced safely; remove it and grant rw only if intended"
                );
            }
            policy.devices.push(DeviceBind { path: path.clone() });
        }
        Ok(policy)
    }
}

pub(super) fn removal_key(value: &str, device: bool) -> Result<String> {
    let validated = if device {
        validate_device_path(value)
    } else {
        validate_path(value)
    };
    match validated {
        Ok(path) => Ok(path),
        Err(error) => {
            let path = Path::new(value);
            if !path.is_absolute() || (device && !value.starts_with("/dev/")) {
                return Err(error);
            }
            Ok(value.to_string())
        }
    }
}

pub(super) fn validate_path(value: &str) -> Result<String> {
    let path = Path::new(value);
    if !path.is_absolute() {
        bail!("custom path must be absolute: {value}");
    }
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        bail!("custom path contains ..: {value}");
    }
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("resolving custom path {}", path.display()))?;
    let text = canonical.to_string_lossy().to_string();
    if text == "/" {
        bail!("the host root cannot be granted");
    }
    for forbidden in [
        "/proc", "/sys", "/dev", "/run", "/etc", "/usr", "/var", "/boot", "/root", "/bin", "/sbin",
        "/lib", "/lib64", "/lib32", "/libx32",
    ] {
        if text == forbidden || text.starts_with(&format!("{forbidden}/")) {
            bail!("custom path is reserved: {text}");
        }
    }
    if text
        .strip_prefix('/')
        .and_then(|path| path.split('/').next())
        .is_some_and(|component| component.starts_with("lib"))
    {
        bail!("custom path is reserved: {text}");
    }
    if ["/home", "/tmp", "/mnt", "/opt"]
        .iter()
        .any(|forbidden| text == *forbidden)
    {
        bail!("custom path is too broad: {text}");
    }
    Ok(text)
}
