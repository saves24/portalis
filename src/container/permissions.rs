//! The per-container permission registry and stored leaf states.

use anyhow::{bail, Context, Result};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::layout::{self, ContainerEntry};
use super::permission_data::{PathAccess, PermissionSet};
use super::policy::{BindPath, DeviceBind, Policy};
use crate::paths::Paths;

pub(crate) enum Request<'a> {
    List {
        all: bool,
        selectors: &'a [String],
    },
    Category {
        category: &'a str,
        state: &'a str,
        selectors: &'a [String],
    },
    Allow {
        permission: &'a str,
        selectors: &'a [String],
    },
    Deny {
        permission: &'a str,
        selectors: &'a [String],
    },
    Reset {
        selectors: &'a [String],
    },
    Path {
        mode: &'a str,
        path: &'a str,
        selectors: &'a [String],
    },
    Unpath {
        path: &'a str,
        selectors: &'a [String],
    },
    HostPath {
        path: &'a str,
        selectors: &'a [String],
    },
    UnhostPath {
        path: &'a str,
        selectors: &'a [String],
    },
    Device {
        mode: &'a str,
        path: &'a str,
        selectors: &'a [String],
    },
    Undevice {
        path: &'a str,
        selectors: &'a [String],
    },
}

#[derive(Debug, Clone, Copy)]
struct Spec {
    id: &'static str,
    category: &'static str,
    description: &'static str,
    risk: &'static str,
}

const SPECS: &[Spec] = &[
    Spec {
        id: "network.internet",
        category: "network",
        description: "Allow the container to reach the host network",
        risk: "high",
    },
    Spec {
        id: "filesystem.downloads.read",
        category: "filesystem",
        description: "Read the user's Downloads directory",
        risk: "medium",
    },
    Spec {
        id: "filesystem.downloads.write",
        category: "filesystem",
        description: "Read and write the user's Downloads directory",
        risk: "high",
    },
    Spec {
        id: "filesystem.documents.read",
        category: "filesystem",
        description: "Read the user's Documents directory",
        risk: "medium",
    },
    Spec {
        id: "filesystem.documents.write",
        category: "filesystem",
        description: "Read and write the user's Documents directory",
        risk: "high",
    },
    Spec {
        id: "hardware.temperature.cpu",
        category: "hardware",
        description: "Read CPU and hwmon temperature sensors",
        risk: "medium",
    },
    Spec {
        id: "hardware.model.board",
        category: "hardware",
        description: "Read the mainboard model fields",
        risk: "medium",
    },
    Spec {
        id: "system.info.os_release",
        category: "system",
        description: "Read the host /etc/os-release file",
        risk: "low",
    },
    Spec {
        id: "devices.gpu",
        category: "devices",
        description: "Access render nodes only under /dev/dri",
        risk: "high",
    },
    Spec {
        id: "devices.microphone",
        category: "devices",
        description: "Access capture PCM nodes only under /dev/snd",
        risk: "high",
    },
    Spec {
        id: "devices.input",
        category: "devices",
        description: "Grant a specific input device with permissions device",
        risk: "high",
    },
];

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

fn removal_key(value: &str, device: bool) -> Result<String> {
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

fn validate_device_path(value: &str) -> Result<String> {
    let path = Path::new(value);
    if !path.is_absolute() || !value.starts_with("/dev/") {
        bail!("device path must be absolute and under /dev: {value}");
    }
    if path
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        bail!("device path contains ..: {value}");
    }
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("resolving device path {}", path.display()))?;
    if !canonical.starts_with("/dev/") {
        bail!("device path resolves outside /dev: {}", canonical.display());
    }
    if matches!(
        canonical.to_string_lossy().as_ref(),
        "/dev/mem"
            | "/dev/kmem"
            | "/dev/port"
            | "/dev/kcore"
            | "/dev/kmsg"
            | "/dev/uinput"
            | "/dev/vhci"
    ) || (canonical.starts_with("/dev/cpu/") && canonical.ends_with("/msr"))
    {
        bail!("this device node is permanently forbidden: {value}");
    }
    use std::os::unix::fs::FileTypeExt;
    let metadata = fs::metadata(&canonical)
        .with_context(|| format!("reading device node {}", canonical.display()))?;
    if !metadata.file_type().is_char_device() {
        bail!("device grants must target character devices, not block devices: {value}");
    }
    Ok(canonical.to_string_lossy().to_string())
}

fn device_nodes(directory: &str, include: impl Fn(&str) -> bool) -> Result<Vec<String>> {
    use std::os::unix::fs::FileTypeExt;
    let entries =
        fs::read_dir(directory).with_context(|| format!("reading device directory {directory}"))?;
    let mut nodes = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !include(name) {
            continue;
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("reading device node {}", path.display()))?;
        if metadata.file_type().is_char_device() {
            nodes.push(path.to_string_lossy().into_owned());
        }
    }
    if nodes.is_empty() {
        bail!("no supported device nodes were found under {directory}");
    }
    nodes.sort();
    Ok(nodes)
}

fn is_capture_pcm(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("pcmC") else {
        return false;
    };
    let Some((card, device)) = rest.split_once('D') else {
        return false;
    };
    !card.is_empty()
        && card.chars().all(|character| character.is_ascii_digit())
        && device.ends_with('c')
        && device[..device.len().saturating_sub(1)]
            .chars()
            .all(|character| character.is_ascii_digit())
}

fn temperature_files() -> Result<Vec<(String, String)>> {
    let mut files = Vec::new();
    for (directory, prefix) in [
        ("/sys/class/thermal", "thermal_zone"),
        ("/sys/class/hwmon", "hwmon"),
    ] {
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error).with_context(|| format!("reading {directory}")),
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if !name.starts_with(prefix) {
                continue;
            }
            if directory == "/sys/class/thermal" {
                let path = entry.path().join("temp");
                if path.is_file() {
                    files.push((
                        fs::canonicalize(&path)?.to_string_lossy().into_owned(),
                        path.to_string_lossy().into_owned(),
                    ));
                }
            } else {
                for sensor in fs::read_dir(entry.path())? {
                    let sensor = sensor?;
                    let name = sensor.file_name();
                    let Some(name) = name.to_str() else {
                        continue;
                    };
                    if name.starts_with("temp")
                        && name.ends_with("_input")
                        && sensor.path().is_file()
                    {
                        files.push((
                            fs::canonicalize(sensor.path())?
                                .to_string_lossy()
                                .into_owned(),
                            sensor.path().to_string_lossy().into_owned(),
                        ));
                    }
                }
            }
        }
    }
    if files.is_empty() {
        bail!("no readable temperature sensor files were found");
    }
    files.sort();
    files.dedup();
    Ok(files)
}

fn validate_path(value: &str) -> Result<String> {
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

/// Applies a permission action to one or more containers.
pub(crate) fn manage(paths: &Paths, action: Request<'_>) -> Result<()> {
    match action {
        Request::List { all, selectors } => list(paths, all, selectors),
        Request::Category {
            category,
            state,
            selectors,
        } => {
            let enabled = parse_state(state)?;
            mutate(paths, selectors, |permissions| {
                permissions.set_category(category, enabled)
            })
        }
        Request::Allow {
            permission,
            selectors,
        } => mutate(paths, selectors, |permissions| {
            permissions.set(permission, true)
        }),
        Request::Deny {
            permission,
            selectors,
        } => mutate(paths, selectors, |permissions| {
            permissions.set(permission, false)
        }),
        Request::Reset { selectors } => mutate(paths, selectors, |permissions| {
            *permissions = PermissionSet::default();
            Ok(())
        }),
        Request::Path {
            mode,
            path,
            selectors,
        } => mutate(paths, selectors, |permissions| {
            permissions.set_path(path, mode)
        }),
        Request::Unpath { path, selectors } => mutate(paths, selectors, |permissions| {
            permissions.remove_path(path)
        }),
        Request::HostPath { path, selectors } => mutate(paths, selectors, |permissions| {
            permissions.set_host_path(path)
        }),
        Request::UnhostPath { path, selectors } => mutate(paths, selectors, |permissions| {
            permissions.remove_host_path(path)
        }),
        Request::Device {
            mode,
            path,
            selectors,
        } => mutate(paths, selectors, |permissions| {
            permissions.set_device_node(path, mode)
        }),
        Request::Undevice { path, selectors } => mutate(paths, selectors, |permissions| {
            permissions.remove_device_node(path)
        }),
    }
}

fn parse_state(value: &str) -> Result<bool> {
    match value {
        "on" | "true" | "enable" | "enabled" => Ok(true),
        "off" | "false" | "disable" | "disabled" => Ok(false),
        _ => bail!("permission state must be on or off: {value}"),
    }
}

fn list(paths: &Paths, all: bool, selectors: &[String]) -> Result<()> {
    let entries = if all {
        if !selectors.is_empty() {
            bail!("list --all does not take selectors");
        }
        layout::list_entries(paths)?
    } else {
        selected(paths, selectors)?
    };
    if entries.is_empty() {
        say!("no containers");
        return Ok(());
    }
    for entry in entries {
        let name = &entry.manifest.plan.metadata.name;
        say!("{}", layout::selector(name, &entry.id));
        for line in entry.manifest.permissions.list_lines() {
            say!("  {line}");
        }
    }
    Ok(())
}

fn selected(paths: &Paths, selectors: &[String]) -> Result<Vec<ContainerEntry>> {
    if selectors.is_empty() {
        bail!("select at least one container selector");
    }
    let mut entries = Vec::new();
    for selector in selectors {
        if !selector.contains('@') {
            bail!(
                "{selector} is host software, not an application container; permissions apply only to <software>@<id> containers"
            );
        }
        let entry = layout::find_selector(paths, selector)?;
        if entries
            .iter()
            .any(|existing: &ContainerEntry| existing.id == entry.id)
        {
            continue;
        }
        entries.push(entry);
    }
    Ok(entries)
}

struct LauncherChange {
    qualified: PathBuf,
    bare: PathBuf,
    target: String,
    activate_bare: bool,
    old_qualified: Option<Vec<u8>>,
    old_bare: Option<Vec<u8>>,
}

struct Change {
    entry: ContainerEntry,
    old_manifest: Vec<u8>,
    manifest_path: PathBuf,
    policy: Policy,
    qualified: PathBuf,
    bare: PathBuf,
    qualified_active: bool,
    old_qualified: Option<Vec<u8>>,
    old_bare: Option<Vec<u8>>,
    command_launchers: Vec<LauncherChange>,
    create_os_release: bool,
}

fn mutate<F>(paths: &Paths, selectors: &[String], update: F) -> Result<()>
where
    F: Fn(&mut PermissionSet) -> Result<()>,
{
    let entries = selected(paths, selectors)?;
    if entries.is_empty() {
        bail!("no container selectors");
    }

    // Validate and build all changes before writing anything.
    let all_entries = layout::list_entries(paths)?;
    let mut planned_bare = BTreeSet::new();
    let mut changes = Vec::new();
    for mut entry in entries {
        let mut next = entry.manifest.clone();
        update(&mut next.permissions)?;
        let policy = next.permissions.policy()?;
        let name = next.plan.metadata.name.clone();
        let root = layout::root(paths, &entry.id);
        let manifest_path = layout::manifest_path(paths, &entry.id);
        let old_manifest = layout::read_manifest_bytes(paths, &entry.id)?;
        let create_os_release = next.permissions.get("system.info.os_release")?
            && !root.join("etc/os-release").exists();
        let mut command_launchers = Vec::new();
        let mut qualified = PathBuf::new();
        let mut bare = PathBuf::new();
        let mut qualified_active = false;
        let mut old_qualified = None;
        let mut old_bare = None;
        if next.commands.is_empty() {
            let target = next.entry.clone();
            qualified = layout::qualified_launcher(paths, &name, layout::short_id(&entry.id));
            bare = layout::launcher_path(paths, &next);
            qualified_active = target.is_some()
                && layout::active_id(paths, &name)?.as_deref() == Some(entry.id.as_str());
            old_qualified = super::install::read_optional_entry(&qualified)?;
            if old_qualified
                .as_deref()
                .is_some_and(|body| !super::install::is_portalis_launcher(body))
            {
                bail!(
                    "refusing to replace {}; it is not a Portalis launcher",
                    qualified.display()
                );
            }
            old_bare = if qualified_active {
                super::install::read_optional_entry(&bare)?
            } else {
                None
            };
            if old_bare
                .as_deref()
                .is_some_and(|body| !super::install::is_portalis_launcher(body))
            {
                bail!(
                    "refusing to replace {}; it is not a Portalis launcher",
                    bare.display()
                );
            }
            if let Some(target) = target {
                super::launcher::script("container", &name, &root, &target, &policy)?;
            }
        } else {
            let active = layout::active_id(paths, &name)?.as_deref() == Some(entry.id.as_str());
            for target in layout::launcher_commands(&next) {
                let Some(command) = layout::command_name(&target) else {
                    continue;
                };
                let qualified_path = layout::command_qualified_launcher(
                    paths,
                    &command,
                    layout::short_id(&entry.id),
                );
                let old_qualified = super::install::read_optional_entry(&qualified_path)?;
                if old_qualified
                    .as_deref()
                    .is_some_and(|body| !super::install::is_portalis_launcher(body))
                {
                    bail!(
                        "refusing to replace {}; it is not a Portalis launcher",
                        qualified_path.display()
                    );
                }
                let bare_path =
                    super::install::command_bare_path(paths, &next.plan, &target, &command);
                let mut activate_bare = active
                    && !super::host_integration::bare_launcher_conflict(
                        paths,
                        &command,
                        &name,
                        &entry.id,
                        &all_entries,
                    )?;
                if activate_bare && !planned_bare.insert(bare_path.clone()) {
                    activate_bare = false;
                }
                let old_bare = if activate_bare {
                    super::install::read_optional_entry(&bare_path)?
                } else {
                    None
                };
                if old_bare
                    .as_deref()
                    .is_some_and(|body| !super::install::is_portalis_launcher(body))
                {
                    continue;
                }
                super::launcher::script("container", &name, &root, &target, &policy)?;
                command_launchers.push(LauncherChange {
                    qualified: qualified_path,
                    bare: bare_path,
                    target,
                    activate_bare,
                    old_qualified,
                    old_bare,
                });
            }
        }
        entry.manifest = next;
        changes.push(Change {
            entry,
            old_manifest,
            manifest_path,
            policy,
            qualified,
            bare,
            qualified_active,
            old_qualified,
            old_bare,
            command_launchers,
            create_os_release,
        });
    }

    if changes.is_empty() {
        return Ok(());
    }

    let mut journal = super::mutation::MutationJournal::begin(paths, "permissions")?;
    for change in &changes {
        journal.record(paths, &change.manifest_path)?;
        if !change.command_launchers.is_empty() {
            for launcher in &change.command_launchers {
                journal.record(paths, &launcher.qualified)?;
                if launcher.activate_bare {
                    journal.record(paths, &launcher.bare)?;
                }
            }
        } else {
            journal.record(paths, &change.qualified)?;
            if change.qualified_active {
                journal.record(paths, &change.bare)?;
            }
        }
    }

    let mut written_manifests: Vec<usize> = Vec::new();
    let mut written_entries: Vec<usize> = Vec::new();
    let mut created_os_release: Vec<usize> = Vec::new();
    let result = (|| -> Result<()> {
        for (index, change) in changes.iter().enumerate() {
            layout::write_manifest(paths, &change.entry.id, &change.entry.manifest)?;
            written_manifests.push(index);
        }
        for (index, change) in changes.iter().enumerate() {
            if change.create_os_release {
                create_os_release(&layout::root(paths, &change.entry.id))?;
                created_os_release.push(index);
            }
            let root = layout::root(paths, &change.entry.id);
            if !change.command_launchers.is_empty() {
                for launcher in &change.command_launchers {
                    if !launcher.activate_bare {
                        continue;
                    }
                    if let Some(body) = super::install::read_optional_entry(&launcher.bare)? {
                        if !super::install::is_portalis_launcher(&body) {
                            bail!(
                                "refusing to replace {}; it is not a Portalis launcher",
                                launcher.bare.display()
                            );
                        }
                        if let Some(owner) =
                            super::host_integration::launcher_owner_id(&body)
                        {
                            let same_software = owner == change.entry.id
                                || all_entries.iter().any(|entry| {
                                    entry.id == owner
                                        && entry.manifest.plan.metadata.name
                                            == change.entry.manifest.plan.metadata.name
                                });
                            if !same_software {
                                bail!(
                                    "refusing to replace {}; it belongs to another Portalis container",
                                    launcher.bare.display()
                                );
                            }
                        }
                    }
                }
                let specs: Vec<_> = change
                    .command_launchers
                    .iter()
                    .map(|launcher| super::host_integration::LauncherSpec {
                        qualified: launcher.qualified.clone(),
                        bare: Some(launcher.bare.clone()),
                        target: launcher.target.clone(),
                        activate_bare: launcher.activate_bare,
                    })
                    .collect();
                super::host_integration::write_launchers(
                    paths,
                    &change.entry.id,
                    &root,
                    &change.entry.manifest.plan.metadata.name,
                    &specs,
                    &[],
                    &change.policy,
                )?;
                written_entries.push(index);
            } else {
                let target = change.entry.manifest.entry.as_deref();
                if let Some(target) = target {
                    super::host_integration::write_launcher_pair(
                        paths,
                        &change.entry.id,
                        &change.qualified,
                        &change.bare,
                        &change.entry.manifest.plan.metadata.name,
                        &root,
                        target,
                        &change.policy,
                        change.qualified_active,
                    )?;
                    written_entries.push(index);
                }
            }
        }
        Ok(())
    })();

    if let Err(error) = result {
        let mut rollback_errors = Vec::new();
        for index in written_entries.iter().rev() {
            let change = &changes[*index];
            if !change.command_launchers.is_empty() {
                for launcher in change.command_launchers.iter().rev() {
                    if let Err(rollback) =
                        restore(&launcher.qualified, &launcher.old_qualified, 0o755)
                    {
                        rollback_errors
                            .push(format!("{}: {rollback:#}", launcher.qualified.display()));
                    }
                    if launcher.activate_bare {
                        if let Err(rollback) =
                            restore(&launcher.bare, &launcher.old_bare, 0o755)
                        {
                            rollback_errors
                                .push(format!("{}: {rollback:#}", launcher.bare.display()));
                        }
                    }
                }
            } else {
                if let Err(rollback) = restore(&change.qualified, &change.old_qualified, 0o755) {
                    rollback_errors.push(format!("{}: {rollback:#}", change.qualified.display()));
                }
                if change.qualified_active {
                    if let Err(rollback) = restore(&change.bare, &change.old_bare, 0o755) {
                        rollback_errors.push(format!("{}: {rollback:#}", change.bare.display()));
                    }
                }
            }
        }
        for index in created_os_release.iter().rev() {
            let change = &changes[*index];
            let path = layout::root(paths, &change.entry.id).join("etc/os-release");
            if let Err(rollback) = remove_file_if_present(&path) {
                rollback_errors.push(format!("{}: {rollback:#}", path.display()));
            }
        }
        for index in written_manifests.iter().rev() {
            let change = &changes[*index];
            if let Err(rollback) = restore(
                &change.manifest_path,
                &Some(change.old_manifest.clone()),
                0o600,
            ) {
                rollback_errors.push(format!("{}: {rollback:#}", change.manifest_path.display()));
            }
        }
        if !rollback_errors.is_empty() {
            return Err(anyhow::anyhow!(
                "permission update failed: {error:#}; rollback was incomplete: {}",
                rollback_errors.join("; ")
            ));
        }
        return Err(error);
    }

    for change in &changes {
        let name = &change.entry.manifest.plan.metadata.name;
        say!("updated {}", layout::selector(name, &change.entry.id));
    }
    journal.commit()?;
    Ok(())
}

fn restore(path: &Path, content: &Option<Vec<u8>>, mode: u32) -> Result<()> {
    match content {
        Some(content) => write_private_atomic(path, content, mode),
        None => {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => {
                    return Err(error).with_context(|| format!("removing {}", path.display()))
                }
            }
            if let Some(parent) = path.parent() {
                crate::util::sync_dir(parent)?;
            }
            Ok(())
        }
    }
}

fn write_private_atomic(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut created = false;
    let result = (|| -> Result<()> {
        use std::io::Write;
        let mut file = crate::util::create_private(&temporary)?;
        created = true;
        file.write_all(content)
            .with_context(|| format!("writing {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("flushing {}", temporary.display()))?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(mode))?;
        fs::rename(&temporary, path).with_context(|| format!("publishing {}", path.display()))?;
        if let Some(parent) = path.parent() {
            crate::util::sync_dir(parent)?;
        }
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn create_os_release(root: &Path) -> Result<()> {
    let path = root.join("etc/os-release");
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("os-release path has no parent"))?;
    super::root::ensure_directory_tree(parent)?;
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .with_context(|| format!("creating {}", path.display()))?;
    if let Err(error) = file.sync_all() {
        let cleanup = fs::remove_file(&path);
        return match cleanup {
            Ok(()) => Err(error).with_context(|| format!("flushing {}", path.display())),
            Err(cleanup) => Err(anyhow::anyhow!(
                "flushing {} failed: {error}; removing the new file failed: {cleanup}",
                path.display()
            )),
        };
    }
    if let Err(error) = crate::util::sync_dir(parent) {
        let cleanup = fs::remove_file(&path);
        return match cleanup {
            Ok(()) => Err(error).with_context(|| format!("syncing {}", parent.display())),
            Err(cleanup) => Err(anyhow::anyhow!(
                "syncing {} failed: {error:#}; removing the new file {} failed: {cleanup}",
                parent.display(),
                path.display()
            )),
        };
    }
    Ok(())
}

fn remove_file_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                crate::util::sync_dir(parent)?;
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("removing {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn category_state_is_computed_from_leaves() {
        let mut set = PermissionSet::default();
        assert_eq!(set.category_state("network").unwrap(), "off");
        set.set("network.internet", true).unwrap();
        assert_eq!(set.category_state("network").unwrap(), "on");
        set.set_category("hardware", true).unwrap();
        assert_eq!(set.category_state("hardware").unwrap(), "on");
        set.set("hardware.model.board", false).unwrap();
        assert_eq!(set.category_state("hardware").unwrap(), "partial");
    }

    #[test]
    fn unknown_permissions_are_rejected() {
        let mut set = PermissionSet::default();
        assert!(set.set("network.no_such_leaf", true).is_err());
        assert!(set.set_category("no_such_category", true).is_err());
    }

    #[test]
    fn custom_paths_have_separate_read_and_write_modes() {
        let work = tempfile::tempdir().unwrap();
        let path = work.path().to_string_lossy().to_string();
        let mut set = PermissionSet::default();
        set.set_path(&path, "rw").unwrap();
        let policy = set.policy().unwrap();
        assert!(policy.write.contains(&BindPath::Literal(path.clone())));
        assert!(policy.read.contains(&BindPath::Literal(path.clone())));
        assert!(set.set_path(&path, "write").is_err());
        set.remove_path(&path).unwrap();
        assert!(!set.list_lines().iter().any(|line| line.contains(&path)));
    }

    #[test]
    fn selected_leaves_drive_the_launcher_policy() {
        let mut set = PermissionSet::default();
        set.set("network.internet", true).unwrap();
        set.set("filesystem.downloads.write", true).unwrap();
        let policy = set.policy().unwrap();
        assert!(policy.network);
        assert!(policy
            .write
            .contains(&BindPath::HomeSubdir("Downloads".into())));
        assert!(policy
            .read
            .contains(&BindPath::HomeSubdir("Downloads".into())));
    }

    #[test]
    fn broad_host_and_input_device_categories_are_rejected() {
        let mut set = PermissionSet::default();
        assert!(set.set_category("host", true).is_err());
        assert!(set.set("devices.input", true).is_err());
    }

    #[test]
    fn capture_pcm_match_does_not_include_playback_or_control_nodes() {
        assert!(is_capture_pcm("pcmC0D0c"));
        assert!(!is_capture_pcm("pcmC0D0p"));
        assert!(!is_capture_pcm("controlC0"));
    }

    #[test]
    fn custom_path_protects_system_roots() {
        for path in [
            "/bin", "/sbin", "/lib", "/lib64", "/libexec", "/home", "/tmp", "/mnt", "/opt",
        ] {
            if Path::new(path).exists() {
                assert!(validate_path(path).is_err(), "{path} was accepted");
            }
        }
    }

    #[test]
    fn os_release_creation_refuses_a_dangling_symlink() {
        let work = tempfile::tempdir().unwrap();
        let root = work.path().join("root");
        fs::create_dir_all(root.join("etc")).unwrap();
        let outside = work.path().join("outside");
        std::os::unix::fs::symlink(&outside, root.join("etc/os-release")).unwrap();
        assert!(create_os_release(&root).is_err());
        assert!(!outside.exists());
    }
}
