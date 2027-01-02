//! Package format inspection.

use anyhow::{Context, Result};
use std::fs;
use std::path::Path;

use super::types::{
    LifecycleScript, PackageFormat, PackageLifecycle, TriggerDecl, TRIGGER_KIND_ARCH_HOOK,
    TRIGGER_KIND_UNSUPPORTED,
};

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
    for kind in ["preinst", "postinst", "prerm", "postrm", "config"] {
        if let Some(bytes) = crate::distro::deb::control_member(archive, kind)? {
            scripts.push(script(kind, text(&bytes)));
        }
    }
    let mut triggers = Vec::new();
    if let Some(bytes) = crate::distro::deb::control_member(archive, "triggers")? {
        for line in text(&bytes).lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            let Some(kind) = parts.next() else { continue };
            let Some(trigger) = parts.next() else {
                triggers.push(TriggerDecl {
                    kind: TRIGGER_KIND_UNSUPPORTED.into(),
                    name: trimmed.to_string(),
                    body: None,
                });
                continue;
            };
            if matches!(
                kind,
                "interest"
                    | "interest-await"
                    | "interest-noawait"
                    | "activate"
                    | "activate-await"
                    | "activate-noawait"
            ) {
                if parts.next().is_some() {
                    triggers.push(TriggerDecl {
                        kind: TRIGGER_KIND_UNSUPPORTED.into(),
                        name: trimmed.to_string(),
                        body: None,
                    });
                    continue;
                }
                triggers.push(TriggerDecl {
                    kind: kind.to_string(),
                    name: trigger.to_string(),
                    body: None,
                });
            } else {
                triggers.push(TriggerDecl {
                    kind: TRIGGER_KIND_UNSUPPORTED.into(),
                    name: trimmed.to_string(),
                    body: None,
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
        format: PackageFormat::Deb,
        name: name.to_string(),
        version: version.to_string(),
        scripts,
        triggers,
        config_files,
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
            let name = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            triggers.push(TriggerDecl {
                kind: TRIGGER_KIND_ARCH_HOOK.to_string(),
                name,
                body: None,
            });
        }
    }
    Ok(PackageLifecycle {
        format: PackageFormat::Arch,
        name: name.to_string(),
        version: version.to_string(),
        scripts,
        triggers,
        config_files: Vec::new(),
        templates: None,
    })
}
