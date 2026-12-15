use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

pub(super) fn validate_device_path(value: &str) -> Result<String> {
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

pub(super) fn device_nodes(directory: &str, include: impl Fn(&str) -> bool) -> Result<Vec<String>> {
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

pub(super) fn is_capture_pcm(name: &str) -> bool {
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

pub(super) fn temperature_files() -> Result<Vec<(String, String)>> {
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
