//! Generic, payload-derived software capabilities.
//!
//! The profile is intentionally descriptive: installers decide what they can
//! apply in host or container mode. It never branches on a package name.

use anyhow::Result;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

use crate::recipe::BuildManifest;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum SuggestedKind {
    Application,
    Command,
    Runtime,
    SystemComponent,
    Service,
    Init,
    Desktop,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ModeSupport {
    Full,
    Partial,
    NeedsManual,
    SingleProcess,
    ServiceFilesOnly,
    UnsupportedInit,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CommandInfo {
    pub path: String,
    pub name: String,
    pub script: bool,
    pub interpreter: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub(crate) struct IntegrationInfo {
    pub sysusers: Vec<String>,
    pub tmpfiles: Vec<String>,
    pub udev: Vec<String>,
    pub dbus: Vec<String>,
    pub desktop: Vec<String>,
    pub cron: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct SoftwareProfile {
    pub name: String,
    pub version: String,
    pub commands: Vec<CommandInfo>,
    pub libraries: Vec<String>,
    pub config_files: Vec<String>,
    pub services: Vec<String>,
    pub integration: IntegrationInfo,
    pub privileged: Vec<String>,
    pub requires_init: bool,
    pub suggested_kind: SuggestedKind,
    pub host_support: ModeSupport,
    pub container_support: ModeSupport,
    pub notes: Vec<String>,
}

impl SoftwareProfile {
    pub(crate) fn from_manifest(
        name: &str,
        version: &str,
        manifest: &BuildManifest,
        store: &Path,
    ) -> Result<Self> {
        let mut commands = Vec::new();
        let mut libraries = Vec::new();
        let mut config_files = Vec::new();
        let mut services = Vec::new();
        let mut integration = IntegrationInfo::default();
        let mut privileged = Vec::new();
        let mut requires_init = false;
        for file in &manifest.files {
            let path = &file.path;
            let lower = path.to_ascii_lowercase();
            if path.starts_with("/etc/") {
                config_files.push(path.clone());
            }
            if (lower.contains("/systemd/system/") || lower.contains("/systemd/user/"))
                && (lower.ends_with(".service")
                    || lower.ends_with(".socket")
                    || lower.ends_with(".timer")
                    || lower.ends_with(".path"))
            {
                services.push(path.clone());
            }
            if lower.contains("/sysusers.d/") {
                integration.sysusers.push(path.clone());
            }
            if lower.contains("/tmpfiles.d/") {
                integration.tmpfiles.push(path.clone());
            }
            if lower.contains("/udev/rules.d/") {
                integration.udev.push(path.clone());
            }
            if lower.contains("/dbus-1/") {
                integration.dbus.push(path.clone());
            }
            if lower.ends_with(".desktop") {
                integration.desktop.push(path.clone());
            }
            if lower.starts_with("/etc/cron") || lower.starts_with("/usr/lib/tmpfiles.d/cron") {
                integration.cron.push(path.clone());
            }
            if file.mode & 0o6000 != 0 {
                privileged.push(path.clone());
            }
            if is_command_path(path) && file.mode & 0o111 != 0 {
                let source = store_path(store, path);
                let script = source.is_file() && is_script(&source);
                commands.push(CommandInfo {
                    path: path.clone(),
                    name: Path::new(path)
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or(path)
                        .to_string(),
                    script,
                    interpreter: if script {
                        read_interpreter(&source)
                    } else {
                        None
                    },
                });
            }
            if (lower.contains("/lib") && lower.ends_with(".so")) || lower.contains(".so.") {
                libraries.push(path.clone());
            }
            if matches!(
                path.as_str(),
                "/sbin/init" | "/usr/sbin/init" | "/usr/lib/systemd/systemd" | "/lib/systemd/systemd"
            ) {
                requires_init = true;
            }
        }
        let suggested_kind = if requires_init {
            SuggestedKind::Init
        } else if !services.is_empty() {
            SuggestedKind::Service
        } else if !integration.desktop.is_empty() {
            SuggestedKind::Desktop
        } else if !integration.sysusers.is_empty()
            || !integration.tmpfiles.is_empty()
            || !integration.udev.is_empty()
            || !integration.dbus.is_empty()
        {
            SuggestedKind::SystemComponent
        } else if !libraries.is_empty() && commands.is_empty() {
            SuggestedKind::Runtime
        } else if !commands.is_empty() {
            SuggestedKind::Command
        } else {
            SuggestedKind::Application
        };
        let (host_support, container_support, notes) = supports(
            suggested_kind,
            &commands,
            &services,
            &integration,
        );
        Ok(Self {
            name: name.to_string(),
            version: version.to_string(),
            commands,
            libraries,
            config_files,
            services,
            integration,
            privileged,
            requires_init,
            suggested_kind,
            host_support,
            container_support,
            notes,
        })
    }

    pub(crate) fn summary(&self) -> String {
        format!(
            "{} {}: {:?}; host {:?}, container {:?}; {} command(s), {} service(s), {} integration file(s)",
            self.name,
            self.version,
            self.suggested_kind,
            self.host_support,
            self.container_support,
            self.commands.len(),
            self.services.len(),
            self.integration.sysusers.len()
                + self.integration.tmpfiles.len()
                + self.integration.udev.len()
                + self.integration.dbus.len()
                + self.integration.desktop.len()
                + self.integration.cron.len()
        )
    }
}

fn is_command_path(path: &str) -> bool {
    [
        "/usr/bin/",
        "/usr/local/bin/",
        "/usr/sbin/",
        "/usr/local/sbin/",
        "/bin/",
        "/sbin/",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
}

fn store_path(store: &Path, path: &str) -> PathBuf {
    store.join(path.trim_start_matches('/'))
}

fn is_script(path: &Path) -> bool {
    read_interpreter(path).is_some()
}

fn read_interpreter(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let first = bytes.split(|byte| *byte == b'\n').next()?;
    let text = std::str::from_utf8(first).ok()?.trim();
    text.strip_prefix("#!").map(str::trim).map(str::to_string)
}

fn supports(
    kind: SuggestedKind,
    commands: &[CommandInfo],
    services: &[String],
    integration: &IntegrationInfo,
) -> (ModeSupport, ModeSupport, Vec<String>) {
    let mut notes = Vec::new();
    let host = match kind {
        SuggestedKind::Init => ModeSupport::NeedsManual,
        SuggestedKind::Service => ModeSupport::Partial,
        _ => ModeSupport::Full,
    };
    if commands.iter().any(|command| command.script) {
        notes.push("script commands require their shebang interpreter".to_string());
    }
    if !integration.sysusers.is_empty() || !integration.tmpfiles.is_empty() {
        notes.push("system users/tmpfiles require a host integration step".to_string());
    }
    if !services.is_empty() {
        notes.push("service units are installed but not enabled or started".to_string());
    }
    let container = if kind == SuggestedKind::Init {
        ModeSupport::UnsupportedInit
    } else if !services.is_empty() || !integration.desktop.is_empty() {
        ModeSupport::ServiceFilesOnly
    } else {
        ModeSupport::SingleProcess
    };
    (host, container, notes)
}
