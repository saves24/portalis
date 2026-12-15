//! The per-container permission registry and stored leaf states.

use anyhow::{bail, Result};

use super::layout::{self, ContainerEntry};
use crate::paths::Paths;

use crate::container::permission_data::PermissionSet;

mod apply;
mod devices;
mod plan;
mod state;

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

pub(crate) fn manage(paths: &Paths, action: Request<'_>) -> Result<()> {
    match action {
        Request::List { all, selectors } => list(paths, all, selectors),
        Request::Category {
            category,
            state,
            selectors,
        } => {
            let enabled = parse_state(state)?;
            apply::mutate(paths, selectors, |permissions| {
                permissions.set_category(category, enabled)
            })
        }
        Request::Allow {
            permission,
            selectors,
        } => apply::mutate(paths, selectors, |permissions| {
            permissions.set(permission, true)
        }),
        Request::Deny {
            permission,
            selectors,
        } => apply::mutate(paths, selectors, |permissions| {
            permissions.set(permission, false)
        }),
        Request::Reset { selectors } => apply::mutate(paths, selectors, |permissions| {
            *permissions = PermissionSet::default();
            Ok(())
        }),
        Request::Path {
            mode,
            path,
            selectors,
        } => apply::mutate(paths, selectors, |permissions| {
            permissions.set_path(path, mode)
        }),
        Request::Unpath { path, selectors } => apply::mutate(paths, selectors, |permissions| {
            permissions.remove_path(path)
        }),
        Request::HostPath { path, selectors } => apply::mutate(paths, selectors, |permissions| {
            permissions.set_host_path(path)
        }),
        Request::UnhostPath { path, selectors } => apply::mutate(paths, selectors, |permissions| {
            permissions.remove_host_path(path)
        }),
        Request::Device {
            mode,
            path,
            selectors,
        } => apply::mutate(paths, selectors, |permissions| {
            permissions.set_device_node(path, mode)
        }),
        Request::Undevice { path, selectors } => apply::mutate(paths, selectors, |permissions| {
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

#[cfg(test)]
mod tests {
    use super::*;
    use super::apply::create_os_release;
    use super::devices::is_capture_pcm;
    use super::state::validate_path;
    use crate::container::policy::BindPath;
    use std::fs;
    use std::path::Path;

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
