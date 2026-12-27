//! Package lifecycle records and format inspection.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum PackageFormat {
    Debian,
    Rpm,
    Arch,
    Alpine,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LifecycleScript {
    pub(crate) name: String,
    pub(crate) interpreter: Option<String>,
    pub(crate) body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TriggerDecl {
    pub(crate) kind: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) body: Option<String>,
    #[serde(default)]
    pub(crate) operation: Option<String>,
    #[serde(default)]
    pub(crate) when: Option<String>,
    #[serde(default)]
    pub(crate) target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PackageLifecycle {
    pub(crate) format: PackageFormat,
    pub(crate) name: String,
    pub(crate) version: String,
    #[serde(default)]
    pub(crate) scripts: Vec<LifecycleScript>,
    #[serde(default)]
    pub(crate) triggers: Vec<TriggerDecl>,
    #[serde(default)]
    pub(crate) config_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) intercepted_services: Vec<String>,
    #[serde(skip)]
    pub(crate) templates: Option<String>,
}

impl PackageLifecycle {
    pub(crate) fn script(&self, name: &str) -> Option<&LifecycleScript> {
        self.scripts.iter().find(|script| script.name == name)
    }
}

pub(super) fn interpreter_from_body(body: &str) -> Option<String> {
    let line = body.lines().next()?.trim();
    let rest = line.strip_prefix("#!")?.trim();
    if rest.is_empty() {
        return None;
    }
    Some(rest.to_string())
}

pub(super) fn script(name: &str, body: String) -> LifecycleScript {
    LifecycleScript {
        name: name.to_string(),
        interpreter: interpreter_from_body(&body),
        body,
    }
}

pub(super) fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

pub(crate) fn inspect_debian(
    archive: &Path,
    name: &str,
    version: &str,
) -> Result<PackageLifecycle> {
    let mut scripts = Vec::new();
    for kind in ["preinst", "postinst", "prerm", "postrm"] {
        if let Some(bytes) = crate::distro::deb::control_member(archive, kind)? {
            scripts.push(script(kind, text(&bytes)));
        }
    }
    let mut triggers = Vec::new();
    if let Some(bytes) = crate::distro::deb::control_member(archive, "triggers")? {
        for line in text(&bytes).lines() {
            let mut parts = line.split_whitespace();
            let Some(kind) = parts.next() else { continue };
            let Some(trigger) = parts.next() else {
                continue;
            };
            if matches!(
                kind,
                "interest" | "activate" | "interest-noawait" | "activate-noawait"
            ) {
                triggers.push(TriggerDecl {
                    kind: kind.to_string(),
                    name: trigger.to_string(),
                    body: None,
                    operation: None,
                    when: None,
                    target: None,
                });
            }
        }
    }
    let mut config_files = Vec::new();
    if let Some(bytes) = crate::distro::deb::control_member(archive, "conffiles")? {
        for line in text(&bytes).lines() {
            let path = line.trim();
            if !path.is_empty() {
                config_files.push(path.to_string());
            }
        }
    }
    let templates =
        crate::distro::deb::control_member(archive, "templates")?.map(|bytes| text(&bytes));
    Ok(PackageLifecycle {
        format: PackageFormat::Debian,
        name: name.to_string(),
        version: version.to_string(),
        scripts,
        triggers,
        config_files,
        intercepted_services: Vec::new(),
        templates,
    })
}

pub(crate) fn inspect_rpm_lifecycle(package: &crate::distro::rpm::RpmPackage) -> PackageLifecycle {
    PackageLifecycle {
        format: PackageFormat::Rpm,
        name: package.metadata.name.clone(),
        version: package.metadata.version.clone(),
        scripts: package.scripts.clone(),
        triggers: package.triggers.clone(),
        config_files: Vec::new(),
        intercepted_services: Vec::new(),
        templates: None,
    }
}

pub(crate) fn inspect_arch(root: &Path, name: &str, version: &str) -> Result<PackageLifecycle> {
    let mut scripts = Vec::new();
    let install = root.join(".INSTALL");
    if install.is_file() {
        let body = fs::read(&install).with_context(|| format!("reading {}", install.display()))?;
        scripts.push(script(".INSTALL", text(&body)));
    }
    let mut triggers = Vec::new();
    let hooks = root.join("usr/share/libalpm/hooks");
    if hooks.is_dir() {
        let mut paths = Vec::new();
        for entry in fs::read_dir(&hooks)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && entry.path().extension().and_then(|value| value.to_str()) == Some("hook")
            {
                paths.push(entry.path());
            }
        }
        paths.sort();
        for path in paths {
            let body = text(&fs::read(&path)?);
            let mut operation = None;
            let mut when = None;
            let mut target = None;
            let mut exec = None;
            let mut section = String::new();
            for line in body.lines() {
                let line = line.trim();
                if line.starts_with('[') && line.ends_with(']') {
                    section = line[1..line.len() - 1].to_string();
                    continue;
                }
                let Some((key, value)) = line.split_once('=') else {
                    continue;
                };
                let key = key.trim();
                let value = value.trim().to_string();
                match (section.as_str(), key) {
                    ("Trigger", "Operation") => operation = Some(value),
                    ("Trigger", "Target") => target = Some(value),
                    ("Action", "When") => when = Some(value),
                    ("Action", "Exec") => exec = Some(value),
                    _ => {}
                }
            }
            if let Some(exec) = exec {
                triggers.push(TriggerDecl {
                    kind: "arch-hook".to_string(),
                    name: path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned(),
                    body: Some(exec),
                    operation,
                    when,
                    target,
                });
            }
        }
    }
    Ok(PackageLifecycle {
        format: PackageFormat::Arch,
        name: name.to_string(),
        version: version.to_string(),
        scripts,
        triggers,
        config_files: Vec::new(),
        intercepted_services: Vec::new(),
        templates: None,
    })
}

pub(crate) fn inspect_alpine(
    root: &Path,
    name: &str,
    version: &str,
    pkginfo: &str,
) -> Result<PackageLifecycle> {
    let mut scripts = Vec::new();
    for kind in [
        ".pre-install",
        ".post-install",
        ".pre-upgrade",
        ".post-upgrade",
        ".pre-deinstall",
        ".post-deinstall",
        ".trigger",
    ] {
        let path = root.join(kind);
        if path.is_file() {
            let body = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
            scripts.push(script(kind.trim_start_matches('.'), text(&body)));
        }
    }
    let mut triggers = Vec::new();
    for line in pkginfo.lines() {
        let Some((field, value)) = line.split_once('=') else {
            continue;
        };
        if field.trim() != "triggers" {
            continue;
        }
        for entry in value.split_whitespace() {
            let (kind, target) = entry.split_once('=').unwrap_or(("interest", entry));
            triggers.push(TriggerDecl {
                kind: "alpine-trigger".to_string(),
                name: target.to_string(),
                body: None,
                operation: Some(kind.to_string()),
                when: None,
                target: Some(target.to_string()),
            });
        }
    }
    Ok(PackageLifecycle {
        format: PackageFormat::Alpine,
        name: name.to_string(),
        version: version.to_string(),
        scripts,
        triggers,
        config_files: Vec::new(),
        intercepted_services: Vec::new(),
        templates: None,
    })
}
