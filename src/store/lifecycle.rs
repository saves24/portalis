//! Package configuration scripts and triggers for store transactions.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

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
}

impl PackageLifecycle {
    pub(crate) fn script(&self, name: &str) -> Option<&LifecycleScript> {
        self.scripts.iter().find(|script| script.name == name)
    }
}

fn interpreter_from_body(body: &str) -> Option<String> {
    let line = body.lines().next()?.trim();
    let rest = line.strip_prefix("#!")?.trim();
    if rest.is_empty() {
        return None;
    }
    Some(rest.to_string())
}

fn script(name: &str, body: String) -> LifecycleScript {
    LifecycleScript {
        name: name.to_string(),
        interpreter: interpreter_from_body(&body),
        body,
    }
}

fn text(bytes: &[u8]) -> String {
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
    Ok(PackageLifecycle {
        format: PackageFormat::Debian,
        name: name.to_string(),
        version: version.to_string(),
        scripts,
        triggers,
        config_files,
        intercepted_services: Vec::new(),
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
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operation {
    Install,
    Upgrade,
    Remove,
}

#[derive(Debug, Clone)]
pub(crate) enum LifecycleMode {
    Install,
    Upgrade { old_version: String },
}

pub(crate) fn runtime_available() -> bool {
    crate::runtime::isolation::rootfs_available() || crate::util::trusted_program("bwrap").is_some()
}

fn require_lifecycle_runtime(operation: &str, lifecycle: &PackageLifecycle) -> Result<()> {
    if runtime_available() {
        return Ok(());
    }
    bail!(
        "package {operation} lifecycle scripts need an isolation runtime: {} {}",
        lifecycle.name,
        lifecycle.version
    );
}

pub(crate) fn execute_install(
    paths: &crate::paths::Paths,
    plan: &mut crate::store::plan::StorePlan,
    stage_root: &Path,
    mode: &LifecycleMode,
) -> Result<()> {
    let Some(lifecycle) = plan.package_lifecycle.first().cloned() else {
        return Ok(());
    };
    if lifecycle.scripts.is_empty() && lifecycle.triggers.is_empty() {
        return Ok(());
    }
    if paths.is_user() {
        bail!("user scope cannot run system package lifecycle scripts or triggers; use system/root scope");
    }
    require_lifecycle_runtime("install", &lifecycle)?;
    let env_started = Instant::now();
    let command_links = command_compat_links(plan);
    let mut sandbox = Sandbox::new(paths, stage_root, &lifecycle.name, &command_links)?;
    let env_ms = env_started.elapsed().as_millis();
    let scripts_started = Instant::now();
    let (operation, old_version) = match mode {
        LifecycleMode::Install => (Operation::Install, None),
        LifecycleMode::Upgrade { old_version } => (Operation::Upgrade, Some(old_version.as_str())),
    };
    run_format_lifecycle(
        &mut sandbox,
        &lifecycle,
        operation,
        old_version,
        &mut |message| crate::say!("{message}"),
    )?;
    let script_elapsed = scripts_started.elapsed().as_millis();
    sandbox.cleanup_temporary_links();
    let files_started = Instant::now();
    reconcile_plan(plan, stage_root, Some(&crate::store::layout::cas(paths)))?;
    let files_ms = files_started.elapsed().as_millis();
    let services = sandbox.recorded_services();
    if let Some(record) = plan.package_lifecycle.first_mut() {
        record.intercepted_services = services;
    }
    crate::say!(
        "lifecycle  {} {} {} {} {}ms env={}ms scripts={}ms triggers={}ms files={}ms",
        format_name(lifecycle.format),
        lifecycle.name,
        lifecycle.version,
        match operation {
            Operation::Install => "install",
            Operation::Upgrade => "upgrade",
            Operation::Remove => "remove",
        },
        env_ms + script_elapsed + files_ms,
        env_ms,
        script_elapsed.saturating_sub(sandbox.trigger_ms),
        sandbox.trigger_ms,
        files_ms
    );
    Ok(())
}

pub(crate) fn run_old_upgrade_lifecycle(
    paths: &crate::paths::Paths,
    lifecycle: &PackageLifecycle,
    old_root: &Path,
    new_version: &str,
) -> Result<()> {
    if lifecycle.scripts.is_empty() && lifecycle.triggers.is_empty() {
        return Ok(());
    }
    require_lifecycle_runtime("upgrade old-version", lifecycle)?;
    let mut sandbox = Sandbox::new(paths, old_root, &lifecycle.name, &[])?;
    let started = Instant::now();
    match lifecycle.format {
        PackageFormat::Debian => {
            if let Some(script) = lifecycle.script("prerm") {
                sandbox.run_script(
                    script,
                    &["upgrade".to_string(), new_version.to_string()],
                    None,
                )?;
            }
            if let Some(script) = lifecycle.script("postrm") {
                sandbox.run_script(
                    script,
                    &["upgrade".to_string(), new_version.to_string()],
                    None,
                )?;
            }
        }
        PackageFormat::Rpm => {
            let arg = vec!["1".to_string()];
            for name in ["preun", "postun"] {
                if let Some(script) = lifecycle.script(name) {
                    sandbox.run_script(script, &arg, None)?;
                }
            }
        }
        PackageFormat::Arch | PackageFormat::Alpine => {}
    }
    crate::say!(
        "lifecycle  old {} {} {} upgrade {}ms",
        format_name(lifecycle.format),
        lifecycle.name,
        lifecycle.version,
        started.elapsed().as_millis()
    );
    Ok(())
}

pub(crate) fn copy_store_root(source: &Path, destination: &Path) -> Result<()> {
    let source_meta = fs::symlink_metadata(source)?;
    if source_meta.file_type().is_symlink() {
        if fs::symlink_metadata(destination).is_ok() {
            fs::remove_file(destination)?;
        }
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        std::os::unix::fs::symlink(fs::read_link(source)?, destination)?;
        crate::archive::apply_metadata(
            destination,
            source_meta.uid(),
            source_meta.gid(),
            source_meta.mtime() as u32,
            true,
        )?;
        return Ok(());
    }
    if !source_meta.is_dir() {
        bail!("store copy source is not a directory: {}", source.display());
    }
    fs::create_dir_all(destination)?;
    fs::set_permissions(
        destination,
        fs::Permissions::from_mode(source_meta.permissions().mode() & 0o7777),
    )?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let from = entry.path();
        let to = destination.join(entry.file_name());
        let metadata = fs::symlink_metadata(&from)?;
        if metadata.file_type().is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(&from)?, &to)?;
            crate::archive::apply_metadata(
                &to,
                metadata.uid(),
                metadata.gid(),
                metadata.mtime() as u32,
                true,
            )?;
        } else if metadata.is_dir() {
            copy_store_root(&from, &to)?;
        } else if metadata.is_file() {
            fs::copy(&from, &to)?;
            fs::set_permissions(
                &to,
                fs::Permissions::from_mode(metadata.permissions().mode() & 0o7777),
            )?;
            crate::archive::apply_metadata(
                &to,
                metadata.uid(),
                metadata.gid(),
                metadata.mtime() as u32,
                false,
            )?;
        } else if metadata.file_type().is_fifo() {
            let target = CString::new(to.as_os_str().as_bytes())?;
            if unsafe { libc::mkfifo(target.as_ptr(), metadata.mode() & 0o7777) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("creating fifo {}", to.display()));
            }
            crate::archive::apply_metadata(
                &to,
                metadata.uid(),
                metadata.gid(),
                metadata.mtime() as u32,
                false,
            )?;
        }
    }
    crate::archive::apply_metadata(
        destination,
        source_meta.uid(),
        source_meta.gid(),
        source_meta.mtime() as u32,
        false,
    )?;
    Ok(())
}

pub(crate) fn run_remove_lifecycle(
    paths: &crate::paths::Paths,
    lifecycle: &PackageLifecycle,
    stage_root: &Path,
) -> Result<()> {
    if lifecycle.scripts.is_empty() && lifecycle.triggers.is_empty() {
        return Ok(());
    }
    require_lifecycle_runtime("remove", lifecycle)?;
    let mut sandbox = Sandbox::new(paths, stage_root, &lifecycle.name, &[])?;
    let started = Instant::now();
    run_format_lifecycle(
        &mut sandbox,
        lifecycle,
        Operation::Remove,
        None,
        &mut |message| {
            crate::say!("{message}");
        },
    )?;
    crate::say!(
        "lifecycle  {} {} {} remove {}ms",
        format_name(lifecycle.format),
        lifecycle.name,
        lifecycle.version,
        started.elapsed().as_millis()
    );
    Ok(())
}

pub(crate) fn run_upgrade_lifecycle(
    paths: &crate::paths::Paths,
    lifecycle: &PackageLifecycle,
    stage_root: &Path,
    old_version: &str,
) -> Result<()> {
    require_lifecycle_runtime("upgrade", lifecycle)?;
    let mut sandbox = Sandbox::new(paths, stage_root, &lifecycle.name, &[])?;
    let started = Instant::now();
    run_format_lifecycle(
        &mut sandbox,
        lifecycle,
        Operation::Upgrade,
        Some(old_version),
        &mut |message| crate::say!("{message}"),
    )?;
    crate::say!(
        "lifecycle  {} {} {} upgrade {}ms",
        format_name(lifecycle.format),
        lifecycle.name,
        lifecycle.version,
        started.elapsed().as_millis()
    );
    Ok(())
}

fn format_name(format: PackageFormat) -> &'static str {
    match format {
        PackageFormat::Debian => "debian",
        PackageFormat::Rpm => "rpm",
        PackageFormat::Arch => "arch",
        PackageFormat::Alpine => "alpine",
    }
}

fn run_format_lifecycle(
    sandbox: &mut Sandbox,
    lifecycle: &PackageLifecycle,
    operation: Operation,
    old_version: Option<&str>,
    report: &mut dyn FnMut(&str),
) -> Result<()> {
    match lifecycle.format {
        PackageFormat::Debian => {
            let script = |name: &str| lifecycle.script(name);
            let args: Vec<String> = match operation {
                Operation::Install => {
                    if let Some(script) = script("preinst") {
                        sandbox.run_script(script, &["install".to_string()], None)?;
                    }
                    vec!["configure".to_string()]
                }
                Operation::Upgrade => {
                    let old = old_version.unwrap_or("").to_string();
                    if let Some(script) = script("preinst") {
                        sandbox.run_script(script, &["upgrade".to_string(), old.clone()], None)?;
                    }
                    vec!["configure".to_string(), old]
                }
                Operation::Remove => {
                    if let Some(script) = script("prerm") {
                        sandbox.run_script(script, &["remove".to_string()], None)?;
                    }
                    vec!["remove".to_string()]
                }
            };
            if let Some(script) = script(if matches!(operation, Operation::Remove) {
                "postrm"
            } else {
                "postinst"
            }) {
                sandbox.run_script(script, &args, None)?;
            }
            let activated: Vec<String> = lifecycle
                .triggers
                .iter()
                .filter(|trigger| trigger.kind.starts_with("activate"))
                .map(|trigger| trigger.name.clone())
                .collect();
            if !activated.is_empty() {
                if let Some(script) = script("postinst") {
                    let mut args = vec!["triggered".to_string()];
                    args.extend(activated);
                    sandbox.run_trigger(script, &args)?;
                }
            }
        }
        PackageFormat::Rpm => {
            let n = match operation {
                Operation::Install => 1,
                Operation::Upgrade => 2,
                Operation::Remove => 0,
            };
            let arg = vec![n.to_string()];
            match operation {
                Operation::Install | Operation::Upgrade => {
                    for name in ["pretrans", "pre"] {
                        if let Some(script) = lifecycle.script(name) {
                            sandbox.run_script(script, &arg, None)?;
                        }
                    }
                    if let Some(script) = lifecycle.script("post") {
                        sandbox.run_script(script, &arg, None)?;
                    }
                    run_rpm_triggers(sandbox, lifecycle, &arg)?;
                    if let Some(script) = lifecycle.script("posttrans") {
                        sandbox.run_script(script, &arg, None)?;
                    }
                }
                Operation::Remove => {
                    for name in ["preun", "postun"] {
                        if let Some(script) = lifecycle.script(name) {
                            sandbox.run_script(script, &arg, None)?;
                        }
                    }
                    run_rpm_triggers(sandbox, lifecycle, &arg)?;
                }
            }
        }
        PackageFormat::Arch => {
            let Some(install) = lifecycle.script(".INSTALL") else {
                run_arch_hooks(sandbox, lifecycle, operation)?;
                return Ok(());
            };
            let (function, args): (&str, Vec<String>) = match operation {
                Operation::Install => {
                    if let Some(version) = Some(lifecycle.version.as_str()) {
                        ("pre_install", vec![version.to_string()])
                    } else {
                        unreachable!()
                    }
                }
                Operation::Upgrade => (
                    "pre_upgrade",
                    vec![
                        lifecycle.version.clone(),
                        old_version.unwrap_or("").to_string(),
                    ],
                ),
                Operation::Remove => ("pre_remove", vec![lifecycle.version.clone()]),
            };
            sandbox.run_install_function(install, function, &args)?;
            let post_function = match operation {
                Operation::Install => "post_install",
                Operation::Upgrade => "post_upgrade",
                Operation::Remove => "post_remove",
            };
            sandbox.run_install_function(install, post_function, &args)?;
            run_arch_hooks(sandbox, lifecycle, operation)?;
        }
        PackageFormat::Alpine => {
            let old = old_version.unwrap_or("");
            let (pre, post, args): (&str, &str, Vec<String>) = match operation {
                Operation::Install => (
                    "pre-install",
                    "post-install",
                    vec![lifecycle.version.clone()],
                ),
                Operation::Upgrade => (
                    "pre-upgrade",
                    "post-upgrade",
                    vec![lifecycle.version.clone(), old.to_string()],
                ),
                Operation::Remove => (
                    "pre-deinstall",
                    "post-deinstall",
                    vec![lifecycle.version.clone()],
                ),
            };
            if let Some(script) = lifecycle.script(pre) {
                sandbox.run_script(script, &args, None)?;
            }
            if let Some(script) = lifecycle.script(post) {
                sandbox.run_script(script, &args, None)?;
            }
            if let Some(script) = lifecycle.script("trigger") {
                let op = match operation {
                    Operation::Install => "install",
                    Operation::Upgrade => "upgrade",
                    Operation::Remove => "remove",
                };
                sandbox.run_trigger(script, &[op.to_string(), lifecycle.name.clone()])?;
            }
        }
    }
    report(&format!(
        "lifecycle  {} {} {} {:?}",
        format_name(lifecycle.format),
        lifecycle.name,
        lifecycle.version,
        operation
    ));
    Ok(())
}

fn run_rpm_triggers(
    sandbox: &mut Sandbox,
    lifecycle: &PackageLifecycle,
    args: &[String],
) -> Result<()> {
    for trigger in &lifecycle.triggers {
        if trigger.kind != "rpm-trigger" {
            continue;
        }
        if trigger.name != "*" && trigger.name != lifecycle.name {
            continue;
        }
        let Some(body) = &trigger.body else { continue };
        let script = LifecycleScript {
            name: "trigger".to_string(),
            interpreter: None,
            body: body.clone(),
        };
        sandbox.run_trigger(&script, args)?;
    }
    Ok(())
}

fn run_arch_hooks(
    sandbox: &mut Sandbox,
    lifecycle: &PackageLifecycle,
    operation: Operation,
) -> Result<()> {
    let op = match operation {
        Operation::Install => "Install",
        Operation::Upgrade => "Upgrade",
        Operation::Remove => "Remove",
    };
    for trigger in &lifecycle.triggers {
        if trigger.kind != "arch-hook" {
            continue;
        }
        let allows_op = trigger
            .operation
            .as_deref()
            .map(|value| value.split_whitespace().any(|item| item == op))
            .unwrap_or(false);
        if !allows_op {
            continue;
        }
        let Some(exec) = &trigger.body else { continue };
        let when = trigger.when.as_deref().unwrap_or("PostTransaction");
        let when_short = when.split_whitespace().next().unwrap_or(when);
        if when_short == "PreTransaction" {
            sandbox.run_command(exec, &[])?;
        }
    }
    for trigger in &lifecycle.triggers {
        if trigger.kind != "arch-hook" {
            continue;
        }
        let allows_op = trigger
            .operation
            .as_deref()
            .map(|value| value.split_whitespace().any(|item| item == op))
            .unwrap_or(false);
        if !allows_op {
            continue;
        }
        let Some(exec) = &trigger.body else { continue };
        let when = trigger.when.as_deref().unwrap_or("PostTransaction");
        let when_short = when.split_whitespace().next().unwrap_or(when);
        if when_short != "PreTransaction" {
            sandbox.run_command(exec, &[])?;
        }
    }
    Ok(())
}

fn reconcile_file_kind(
    path: &Path,
    target: &str,
    cas_root: Option<&Path>,
) -> Result<crate::store::plan::PlanEntryKind> {
    let sha256 = if crate::store::cas::manifest_path_tracks_cas(target) {
        if let Some(cas_root) = cas_root {
            let cas = crate::store::cas::CasStore::new(cas_root.to_path_buf());
            cas.add_file(path)
                .with_context(|| format!("storing lifecycle output {target} in CAS"))?
        } else {
            crate::util::sha256_file(path)?
        }
    } else {
        crate::util::sha256_file(path)?
    };
    Ok(crate::store::plan::PlanEntryKind::File { sha256 })
}

pub(crate) fn reconcile_plan(
    plan: &mut crate::store::plan::StorePlan,
    stage_root: &Path,
    cas_root: Option<&Path>,
) -> Result<()> {
    crate::file_capability::ensure_tree_absent(stage_root, "lifecycle staging")?;
    let mut paths = Vec::new();
    collect_paths(stage_root, stage_root, &mut paths)?;
    paths.sort();
    let existing_targets: std::collections::BTreeSet<String> =
        paths.iter().map(|(target, _)| target.clone()).collect();
    plan.entries
        .retain(|entry| existing_targets.contains(&entry.target));
    let mut owners = std::collections::BTreeMap::new();
    let mut inode_groups: std::collections::BTreeMap<(u64, u64), Vec<String>> =
        std::collections::BTreeMap::new();
    for (target, path) in &paths {
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("inspecting lifecycle output {}", path.display()))?;
        owners.insert(
            target.clone(),
            (metadata.uid(), metadata.gid(), metadata.mtime() as u32),
        );
        if metadata.file_type().is_file() {
            inode_groups
                .entry((metadata.dev(), metadata.ino()))
                .or_default()
                .push(target.clone());
        }
    }
    let mut hardlinks = std::collections::BTreeMap::new();
    for group in inode_groups.values() {
        if group.len() < 2 {
            continue;
        }
        let representative = group.iter().min().cloned().unwrap_or_default();
        for alias in group {
            if alias != &representative {
                hardlinks.insert(alias.clone(), representative.clone());
            }
        }
    }
    plan.owners = owners;
    plan.hardlinks = hardlinks;
    for (target, path) in paths {
        if target == "/manifest.json" {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspecting lifecycle output {}", path.display()))?;
        let raw_mode = if metadata.file_type().is_symlink() {
            0o777
        } else {
            metadata.permissions().mode() & 0o7777
        };
        let special_mode = if metadata.file_type().is_symlink() {
            0
        } else {
            raw_mode & 0o6000
        };
        let mode = raw_mode & !0o6000;
        if special_mode != 0 {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).with_context(|| {
                format!("removing privilege bits from lifecycle output {target}")
            })?;
        }
        if let Some(existing) = plan.entries.iter_mut().find(|entry| entry.target == target) {
            if special_mode != 0 {
                existing.original_mode = Some(raw_mode);
            }
        }
        if metadata.file_type().is_symlink() {
            let link = fs::read_link(&path)?;
            let Some(link_text) = link.to_str() else {
                bail!("package script produced a non-UTF-8 symlink target: {target}");
            };
            crate::store::root::validate_link(&target, link_text)
                .with_context(|| format!("invalid lifecycle symlink {target}"))?;
        } else if !metadata.is_dir() && !metadata.is_file() {
            bail!(
                "package script produced an unsupported special file at {target} (mode {:o})",
                mode & 0o170000
            );
        }
        if let Some(existing) = plan.entries.iter().find(|entry| entry.target == target) {
            if metadata.file_type().is_symlink() {
                let link = fs::read_link(&path)?.to_string_lossy().to_string();
                if existing.kind
                    == (crate::store::plan::PlanEntryKind::Symlink {
                        target: link.clone(),
                    })
                    && existing.mode == mode
                {
                    continue;
                }
                let entry = crate::store::plan::PlanEntry {
                    source: path,
                    target,
                    host_path: existing.host_path.clone(),
                    package: Some(plan.metadata.name.clone()),
                    original_mode: existing
                        .original_mode
                        .or((special_mode != 0).then_some(raw_mode)),
                    original_capability: None,
                    identity: None,
                    mode,
                    kind: crate::store::plan::PlanEntryKind::Symlink { target: link },
                    origin: crate::store::plan::PlanEntryOrigin::Package,
                };
                plan.entries.retain(|item| item.target != entry.target);
                plan.insert_entry(entry)?;
            } else if metadata.is_dir() {
                if existing.kind == crate::store::plan::PlanEntryKind::Directory
                    && existing.mode == mode
                {
                    continue;
                }
                let entry = crate::store::plan::PlanEntry {
                    source: path,
                    target,
                    host_path: existing.host_path.clone(),
                    package: Some(plan.metadata.name.clone()),
                    original_mode: existing
                        .original_mode
                        .or((special_mode != 0).then_some(raw_mode)),
                    original_capability: None,
                    identity: None,
                    mode,
                    kind: crate::store::plan::PlanEntryKind::Directory,
                    origin: crate::store::plan::PlanEntryOrigin::Package,
                };
                plan.entries.retain(|item| item.target != entry.target);
                plan.insert_entry(entry)?;
            } else if metadata.is_file() {
                let kind = reconcile_file_kind(&path, &target, cas_root)?;
                if existing.kind == kind && existing.mode == mode {
                    continue;
                }
                let same_kind = existing.kind == kind;
                let entry = crate::store::plan::PlanEntry {
                    source: path,
                    target,
                    host_path: existing.host_path.clone(),
                    package: Some(plan.metadata.name.clone()),
                    original_mode: existing
                        .original_mode
                        .or((special_mode != 0).then_some(raw_mode)),
                    original_capability: if same_kind {
                        existing.original_capability.clone()
                    } else {
                        None
                    },
                    identity: None,
                    mode,
                    kind,
                    origin: crate::store::plan::PlanEntryOrigin::Package,
                };
                plan.entries.retain(|item| item.target != entry.target);
                plan.insert_entry(entry)?;
            }
            continue;
        }
        let kind = if metadata.file_type().is_symlink() {
            crate::store::plan::PlanEntryKind::Symlink {
                target: fs::read_link(&path)?.to_string_lossy().to_string(),
            }
        } else if metadata.is_dir() {
            crate::store::plan::PlanEntryKind::Directory
        } else if metadata.is_file() {
            reconcile_file_kind(&path, &target, cas_root)?
        } else {
            continue;
        };
        plan.insert_entry(crate::store::plan::PlanEntry {
            source: path,
            target,
            host_path: None,
            package: Some(plan.metadata.name.clone()),
            original_mode: (special_mode != 0).then_some(raw_mode),
            original_capability: None,
            identity: None,
            mode,
            kind,
            origin: crate::store::plan::PlanEntryOrigin::Package,
        })?;
    }
    Ok(())
}

fn collect_paths(root: &Path, current: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let path = entry.path();
        if path == root.join("manifest.json") || path == root.join("manifest.json.bak") {
            continue;
        }
        let rel = path.strip_prefix(root)?;
        let target = format!("/{}", rel.to_string_lossy());
        let metadata = fs::symlink_metadata(&path)?;
        out.push((target, path.clone()));
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            collect_paths(root, &path, out)?;
        }
    }
    Ok(())
}

fn ensure_real_dir(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!(
                "refusing a symlinked directory in the store root: {}",
                path.display()
            )
        }
        Ok(metadata) if !metadata.is_dir() => {
            bail!("store root entry is not a directory: {}", path.display())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
            let metadata = fs::symlink_metadata(path)?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!("store root entry is not a directory: {}", path.display());
            }
            Ok(())
        }
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

fn add_host_tool_link(
    stage_root: &Path,
    relative: &str,
    target: &str,
    links: &mut Vec<PathBuf>,
    dirs: &mut Vec<PathBuf>,
) -> Result<()> {
    let link = stage_root.join(relative);
    if fs::symlink_metadata(&link).is_ok() {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut parent = link.parent();
    while let Some(path) = parent {
        if fs::symlink_metadata(path).is_ok() {
            break;
        }
        missing.push(path.to_path_buf());
        parent = path.parent();
    }
    for path in missing.into_iter().rev() {
        fs::create_dir(&path)?;
        dirs.push(path);
    }
    std::os::unix::fs::symlink(target, &link)?;
    links.push(link);
    Ok(())
}

fn command_compat_links(plan: &crate::store::plan::StorePlan) -> Vec<(String, String)> {
    let mut links = Vec::new();
    for entry in &plan.entries {
        if entry.origin != crate::store::plan::PlanEntryOrigin::Package
            || !matches!(
                entry.kind,
                crate::store::plan::PlanEntryKind::File { .. }
                    | crate::store::plan::PlanEntryKind::Symlink { .. }
            )
            || entry.mode & 0o111 == 0
        {
            continue;
        }
        let Some(host_path) = entry.host_path.as_deref() else {
            continue;
        };
        if host_path == entry.target
            || !host_path.starts_with('/')
            || !entry.target.starts_with('/')
        {
            continue;
        }
        let relative = host_path.trim_start_matches('/').to_string();
        if relative.is_empty()
            || Path::new(&relative)
                .components()
                .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            continue;
        }
        links.push((relative, entry.target.clone()));
    }
    links
}

fn guest_to_host(spec: &crate::runtime::isolation::RootfsSpec, guest: &str) -> Option<PathBuf> {
    let mut best: Option<(usize, PathBuf)> = None;
    for bind in &spec.binds {
        let target = bind.target.trim_end_matches('/');
        if target.is_empty() {
            continue;
        }
        if guest == target {
            return Some(
                bind.source
                    .join(guest.trim_start_matches(target).trim_start_matches('/')),
            );
        }
        if let Some(rest) = guest
            .strip_prefix(target)
            .and_then(|rest| rest.strip_prefix('/'))
        {
            let len = target.len();
            if best.as_ref().is_none_or(|(best_len, _)| len > *best_len) {
                best = Some((len, bind.source.join(rest)));
            }
        }
    }
    best.map(|(_, path)| path)
}

fn host_to_guest(spec: &crate::runtime::isolation::RootfsSpec, host: &Path) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for bind in &spec.binds {
        let source = fs::canonicalize(&bind.source).unwrap_or_else(|_| bind.source.clone());
        if source == host {
            return Some(bind.target.clone());
        }
        if let Ok(rest) = host.strip_prefix(&source) {
            let len = source.as_os_str().len();
            if best.as_ref().is_none_or(|(best_len, _)| len > *best_len) {
                let target = format!(
                    "{}/{}",
                    bind.target.trim_end_matches('/'),
                    rest.to_string_lossy()
                );
                best = Some((len, target));
            }
        }
    }
    best.map(|(_, target)| target)
}

fn rootfs_from_bwrap_args(
    args: &[String],
    parent: &Path,
) -> Result<crate::runtime::isolation::RootfsSpec> {
    use crate::runtime::isolation::{BindMount, RootfsSpec};
    let mut spec = RootfsSpec {
        parent: parent.to_path_buf(),
        binds: Vec::new(),
        tmpfs: Vec::new(),
        dirs: Vec::new(),
        proc: Vec::new(),
        dev: false,
        symlinks: Vec::new(),
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => break,
            "--dir" => {
                let value = args.get(i + 1).context("missing --dir value")?;
                spec.dirs.push(value.clone());
                i += 2;
            }
            "--proc" => {
                let value = args.get(i + 1).context("missing --proc value")?;
                spec.proc.push(value.clone());
                i += 2;
            }
            "--dev" => {
                let _ = args.get(i + 1).context("missing --dev value")?;
                spec.dev = true;
                i += 2;
            }
            "--tmpfs" => {
                let value = args.get(i + 1).context("missing --tmpfs value")?;
                if value != "/" && value != "/run" {
                    spec.tmpfs.push((value.clone(), "mode=1777".to_string()));
                }
                i += 2;
            }
            "--ro-bind" | "--bind" => {
                let readonly = args[i] == "--ro-bind";
                let source = args.get(i + 1).context("missing bind source")?;
                let target = args.get(i + 2).context("missing bind target")?;
                if target != "/" {
                    spec.binds.push(BindMount {
                        source: PathBuf::from(source),
                        target: target.clone(),
                        readonly,
                    });
                }
                i += 3;
            }
            "--symlink" => {
                let target = args.get(i + 1).context("missing symlink target")?;
                let destination = args.get(i + 2).context("missing symlink destination")?;
                spec.symlinks.push((destination.clone(), target.clone()));
                i += 3;
            }
            "--setenv" => i += 3,
            "--cap-drop" => i += 2,
            "--chdir" => i += 2,
            "--die-with-parent"
            | "--new-session"
            | "--clearenv"
            | "--unshare-ipc"
            | "--unshare-pid"
            | "--unshare-net"
            | "--unshare-uts"
            | "--unshare-cgroup"
            | "--unshare-cgroup-try"
            | "--unshare-all"
            | "--unshare-user" => i += 1,
            other => bail!("unsupported bwrap rootfs argument in native isolation: {other}"),
        }
    }
    Ok(spec)
}

struct Sandbox {
    _work: tempfile::TempDir,
    stage_root: PathBuf,
    package_name: String,
    shims: PathBuf,
    runlog: PathBuf,
    scripts: PathBuf,
    script_counter: usize,
    service_actions: Vec<String>,
    trigger_ms: u128,
    temporary_links: Vec<PathBuf>,
    temporary_dirs: Vec<PathBuf>,
    unshare: Option<PathBuf>,
    cas_root: PathBuf,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        self.cleanup_temporary_links();
    }
}

impl Sandbox {
    fn new(
        paths: &crate::paths::Paths,
        stage_root: &Path,
        package_name: &str,
        command_links: &[(String, String)],
    ) -> Result<Self> {
        if !runtime_available() {
            bail!(
                "package scripts require pstratum rootfs isolation or bubblewrap to execute in a controlled container"
            );
        }
        let work = tempfile::tempdir_in(paths.state_dir())
            .context("creating a package script work directory")?;
        let shims = work.path().join("shims");
        let runlog = work.path().join("runlog");
        let scripts = work.path().join("scripts");
        fs::create_dir_all(&shims)?;
        fs::create_dir_all(&runlog)?;
        fs::create_dir_all(&scripts)?;
        let actions = runlog.join("service-actions.log");
        drop(crate::util::create_private(&actions)?);
        for name in [
            "systemctl",
            "service",
            "invoke-rc.d",
            "deb-systemd-helper",
            "deb-systemd-invoke",
            "update-rc.d",
            "chkconfig",
            "rc-update",
            "rc-service",
            "systemd-run",
        ] {
            let path = shims.join(name);
            let body = format!(
                "#!/bin/sh\nprintf '%s %s\\n' '{name}' \"$*\" >> /run/portalis-log/service-actions.log\nfor arg in \"$@\"; do\n  case \"$arg\" in\n    is-enabled|was-enabled) exit 1 ;;\n    is-active|status) exit 3 ;;\n  esac\ndone\nexit 0\n"
            );
            fs::write(&path, body)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        }
        let ownership_log = runlog.join("ownership.log");
        fs::write(&ownership_log, b"")?;
        for (name, action) in [("chown", "u"), ("chgrp", "g")] {
            let path = shims.join(name);
            let body = format!(
                "#!/bin/sh\nset -e\nrecursive=0\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --) shift; break ;;\n    -R|--recursive) recursive=1; shift ;;\n    -*) shift ;;\n    *) break ;;\n  esac\ndone\nif [ $# -lt 2 ]; then echo \"{name}: missing operand\" >&2; exit 1; fi\nspec=\"$1\"; shift\nfor path in \"$@\"; do\n  if [ ! -e \"$path\" ] && [ ! -L \"$path\" ]; then echo \"{name}: cannot access '$path'\" >&2; exit 1; fi\n  printf '%s\\t%s\\t%s\\t%s\\n' '{action}' \"$recursive\" \"$spec\" \"$path\" >> /run/portalis-log/ownership.log\ndone\n"
            );
            fs::write(&path, body)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        }
        for dir in ["etc", "var", "usr"] {
            ensure_real_dir(&stage_root.join(dir))?;
        }
        let mut temporary_links = Vec::new();
        let mut temporary_dirs = Vec::new();
        let usr_bin = stage_root.join("usr/bin");
        if let Ok(metadata) = fs::symlink_metadata(&usr_bin) {
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                let perl = usr_bin.join("perl");
                if fs::symlink_metadata(&perl).is_err() && Path::new("/usr/bin/perl").is_file() {
                    std::os::unix::fs::symlink("/host-tools/bin/perl", &perl)?;
                    temporary_links.push(perl);
                }
            }
        }
        if Path::new("/usr/bin/perl").is_file() {
            for (host, relative) in [
                ("/usr/share/perl", "usr/share/perl"),
                ("/usr/share/perl5", "usr/share/perl5"),
            ] {
                if Path::new(host).is_dir() {
                    add_host_tool_link(
                        stage_root,
                        relative,
                        &format!(
                            "/host-tools/{}",
                            relative.strip_prefix("usr/").unwrap_or(relative)
                        ),
                        &mut temporary_links,
                        &mut temporary_dirs,
                    )?;
                }
            }
            if let Some(multiarch) = host_multiarch() {
                for component in ["perl-base", "perl5", "perl"] {
                    let host = format!("/usr/lib/{multiarch}/{component}");
                    if Path::new(&host).is_dir() {
                        add_host_tool_link(
                            stage_root,
                            &format!("usr/lib/{multiarch}/{component}"),
                            &format!("/host-tools/lib/{multiarch}/{component}"),
                            &mut temporary_links,
                            &mut temporary_dirs,
                        )?;
                    }
                }
            }
        }
        for (relative, target) in command_links {
            let path = Path::new(relative);
            if path.is_absolute()
                || path
                    .components()
                    .any(|component| !matches!(component, std::path::Component::Normal(_)))
                || !Path::new(target).is_absolute()
            {
                continue;
            }
            add_host_tool_link(
                stage_root,
                relative,
                target,
                &mut temporary_links,
                &mut temporary_dirs,
            )?;
        }
        let unshare = crate::util::trusted_program("unshare").filter(|path| {
            std::process::Command::new(path)
                .args([
                    "--user",
                    "--map-users=0:0:4294967295",
                    "--map-groups=0:0:4294967295",
                    "--",
                    "/bin/true",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|status| status.success())
                .unwrap_or(false)
        });
        Ok(Self {
            _work: work,
            stage_root: stage_root.to_path_buf(),
            package_name: package_name.to_string(),
            shims,
            runlog,
            scripts,
            script_counter: 0,
            service_actions: Vec::new(),
            trigger_ms: 0,
            temporary_links,
            temporary_dirs,
            unshare,
            cas_root: crate::store::layout::cas(paths),
        })
    }

    fn cleanup_temporary_links(&mut self) {
        while let Some(path) = self.temporary_links.pop() {
            if fs::symlink_metadata(&path)
                .map(|metadata| metadata.file_type().is_symlink())
                .unwrap_or(false)
            {
                let _ = fs::remove_file(&path);
            }
        }
        while let Some(path) = self.temporary_dirs.pop() {
            let _ = fs::remove_dir(&path);
        }
    }

    fn run_script(
        &mut self,
        script: &LifecycleScript,
        args: &[String],
        forced_interpreter: Option<&str>,
    ) -> Result<()> {
        let body = script.body.clone();
        let interpreter = forced_interpreter
            .map(str::to_string)
            .or_else(|| script.interpreter.clone());
        let shell = interpreter_path(interpreter.as_deref())?;
        let args = args.to_vec();
        self.invoke(&body, interpreter.as_deref(), &shell, &args, &script.name)
    }

    fn run_trigger(&mut self, script: &LifecycleScript, args: &[String]) -> Result<()> {
        let started = Instant::now();
        self.run_script(script, args, None)?;
        self.trigger_ms += started.elapsed().as_millis();
        Ok(())
    }

    fn recorded_services(&self) -> Vec<String> {
        self.service_actions.clone()
    }

    fn run_install_function(
        &mut self,
        install: &LifecycleScript,
        function: &str,
        args: &[String],
    ) -> Result<()> {
        let body = format!(
            "set -e\n. /portalis-script.{{source}}\nif command -v {function} >/dev/null 2>&1; then {function} \"$@\"; fi\n"
        );
        let _ = body;
        let source_body = install.body.clone();
        let _ = source_body;
        // The install script is mounted as /portalis-script; run a wrapper
        // that sources it and calls the requested Arch install function.
        let wrapper = format!(
            "set -e\n. /portalis-script\nif command -v {function} >/dev/null 2>&1; then {function} \"$@\"; fi\n"
        );
        self.invoke_arch(&wrapper, install, args, function)
    }

    fn invoke_arch(
        &mut self,
        wrapper: &str,
        install: &LifecycleScript,
        args: &[String],
        label: &str,
    ) -> Result<()> {
        let interpreter = interpreter_path(install.interpreter.as_deref())?;
        self.invoke_with_sources(wrapper, install, &interpreter, args, label)
    }

    fn run_command(&mut self, command: &str, args: &[String]) -> Result<()> {
        let body = format!("#!/bin/sh\nset -e\nexec {command} \"$@\"\n");
        let script = LifecycleScript {
            name: "arch-hook".to_string(),
            interpreter: Some("#!/bin/sh".to_string()),
            body,
        };
        self.run_script(&script, args, Some("/bin/sh"))
    }

    fn invoke(
        &mut self,
        body: &str,
        interpreter: Option<&str>,
        shell: &str,
        args: &[String],
        label: &str,
    ) -> Result<()> {
        let script = LifecycleScript {
            name: label.to_string(),
            interpreter: interpreter.map(str::to_string),
            body: body.to_string(),
        };
        self.invoke_with_sources(body, &script, shell, args, label)
    }

    fn invoke_with_sources(
        &mut self,
        wrapper: &str,
        source: &LifecycleScript,
        shell: &str,
        args: &[String],
        label: &str,
    ) -> Result<()> {
        self.script_counter += 1;
        let id = self.script_counter;
        let log_file = self.runlog.join(format!("script-{id}.log"));
        let is_wrapper = wrapper != source.body;
        let source_name = format!("source-{id}");
        let main_name = format!("main-{id}");
        let source_path = self.scripts.join(&source_name);
        fs::write(&source_path, source.body.as_bytes())?;
        fs::set_permissions(&source_path, fs::Permissions::from_mode(0o755))?;
        let main_path = self.scripts.join(&main_name);
        let main_body = if is_wrapper {
            wrapper.replacen(
                ". /portalis-script",
                &format!(". /scripts/{source_name}"),
                1,
            )
        } else {
            wrapper.to_string()
        };
        fs::write(&main_path, main_body.as_bytes())?;
        fs::set_permissions(&main_path, fs::Permissions::from_mode(0o755))?;
        let log_handle = fs::File::create(&log_file)?;
        let unshare = self.unshare.clone();
        let mut args_cmd = vec!["--die-with-parent".to_string(), "--new-session".to_string()];
        if unshare.is_some() {
            args_cmd.extend(
                [
                    "--unshare-ipc",
                    "--unshare-pid",
                    "--unshare-net",
                    "--unshare-uts",
                    "--unshare-cgroup",
                    "--unshare-cgroup-try",
                ]
                .into_iter()
                .map(str::to_string),
            );
        } else {
            args_cmd.push("--unshare-all".to_string());
        }
        args_cmd.extend(
            ["--clearenv", "--cap-drop", "ALL", "--tmpfs", "/"]
                .into_iter()
                .map(str::to_string),
        );
        add_bind(&mut args_cmd, &self.stage_root.join("etc"), "/etc", false);
        add_bind(&mut args_cmd, &self.stage_root.join("var"), "/var", false);
        add_bind(&mut args_cmd, &self.stage_root.join("usr"), "/usr", false);
        let handled = [
            "etc", "var", "usr", "proc", "dev", "sys", "run", "tmp", "bin", "sbin", "lib", "lib64",
        ];
        if let Ok(entries) = fs::read_dir(&self.stage_root) {
            let mut names: Vec<String> = entries
                .filter_map(|entry| entry.ok())
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| !handled.contains(&name.as_str()))
                .collect();
            names.sort();
            for name in names {
                let path = self.stage_root.join(&name);
                let metadata = fs::symlink_metadata(&path)?;
                if metadata.is_dir() && !metadata.file_type().is_symlink() {
                    add_bind(&mut args_cmd, &path, &format!("/{name}"), false);
                }
            }
        }
        for dir in [
            "/proc",
            "/dev",
            "/tmp",
            "/run",
            "/run/portalis-log",
            "/shims",
            "/host-tools",
            "/host-tools/bin",
            "/host-tools/sbin",
            "/root",
            "/home",
            "/scripts",
        ] {
            args_cmd.push("--dir".into());
            args_cmd.push(dir.into());
        }
        args_cmd.extend([
            "--proc".into(),
            "/proc".into(),
            "--dev".into(),
            "/dev".into(),
            "--tmpfs".into(),
            "/tmp".into(),
            "--tmpfs".into(),
            "/run".into(),
            "--dir".into(),
            "/run/portalis-log".into(),
            "--ro-bind".into(),
            self.runlog.to_string_lossy().to_string(),
            "/run/portalis-log".into(),
            "--bind".into(),
            self.runlog
                .join("service-actions.log")
                .to_string_lossy()
                .to_string(),
            "/run/portalis-log/service-actions.log".into(),
            "--bind".into(),
            self.runlog
                .join("ownership.log")
                .to_string_lossy()
                .to_string(),
            "/run/portalis-log/ownership.log".into(),
            "--ro-bind".into(),
            self.shims.to_string_lossy().to_string(),
            "/shims".into(),
            "--ro-bind".into(),
            self.scripts.to_string_lossy().to_string(),
            "/scripts".into(),
            "--ro-bind".into(),
            "/usr/bin".into(),
            "/host-tools/bin".into(),
            "--ro-bind".into(),
            "/usr/sbin".into(),
            "/host-tools/sbin".into(),
            "--symlink".into(),
            "/host-tools/bin".into(),
            "/bin".into(),
            "--symlink".into(),
            "/host-tools/sbin".into(),
            "/sbin".into(),
        ]);
        let host_dpkg_data = Path::new("/usr/share/dpkg").is_dir();
        if host_dpkg_data {
            args_cmd.extend([
                "--dir".into(),
                "/host-tools/share".into(),
                "--dir".into(),
                "/host-tools/share/dpkg".into(),
                "--ro-bind".into(),
                "/usr/share/dpkg".into(),
                "/host-tools/share/dpkg".into(),
            ]);
        }
        let mut perl_paths = Vec::new();
        for (host, guest) in [
            ("/usr/share/perl", "/host-tools/share/perl"),
            ("/usr/share/perl5", "/host-tools/share/perl5"),
        ] {
            if Path::new(host).is_dir() {
                args_cmd.extend([
                    "--dir".into(),
                    "/host-tools/share".into(),
                    "--dir".into(),
                    guest.to_string(),
                    "--ro-bind".into(),
                    host.to_string(),
                    guest.to_string(),
                ]);
                perl_paths.push(guest.to_string());
            }
        }
        if let Some(multiarch) = host_multiarch() {
            for (host, guest) in [
                (
                    format!("/usr/lib/{multiarch}/perl-base"),
                    format!("/host-tools/lib/{multiarch}/perl-base"),
                ),
                (
                    format!("/usr/lib/{multiarch}/perl5"),
                    format!("/host-tools/lib/{multiarch}/perl5"),
                ),
                (
                    format!("/usr/lib/{multiarch}/perl"),
                    format!("/host-tools/lib/{multiarch}/perl"),
                ),
            ] {
                if Path::new(&host).is_dir() {
                    perl_paths.push(guest);
                }
            }
            for kind in ["perl", "perl5"] {
                if let Ok(entries) = fs::read_dir(format!("/usr/lib/{multiarch}/{kind}")) {
                    for entry in entries.flatten() {
                        if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                            if let Some(name) = entry.file_name().to_str() {
                                perl_paths
                                    .push(format!("/host-tools/lib/{multiarch}/{kind}/{name}"));
                            }
                        }
                    }
                }
            }
            if let Ok(entries) = fs::read_dir("/usr/share/perl") {
                for entry in entries.flatten() {
                    if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                        if let Some(name) = entry.file_name().to_str() {
                            perl_paths.push(format!("/host-tools/share/perl/{name}"));
                        }
                    }
                }
            }
        }
        if let Some(multiarch) = host_multiarch() {
            args_cmd.extend([
                "--dir".into(),
                "/lib".into(),
                "--dir".into(),
                format!("/lib/{multiarch}"),
                "--ro-bind".into(),
                format!("/lib/{multiarch}"),
                format!("/lib/{multiarch}"),
                "--dir".into(),
                "/host-tools/lib".into(),
                "--ro-bind".into(),
                "/usr/lib".into(),
                "/host-tools/lib".into(),
            ]);
        }
        if let Some(loader) = host_loader(&multiarch_dirs()) {
            if let Some(parent) = Path::new(&loader.target).parent() {
                args_cmd.push("--dir".into());
                args_cmd.push(parent.to_string_lossy().to_string());
            }
            args_cmd.push("--ro-bind".into());
            args_cmd.push(loader.source.to_string_lossy().to_string());
            args_cmd.push(loader.target);
        } else if Path::new("/lib64").exists() {
            args_cmd.extend([
                "--dir".into(),
                "/lib64".into(),
                "--ro-bind".into(),
                "/lib64".into(),
                "/lib64".into(),
            ]);
        }
        let path_env = "/shims:/host-tools/bin:/host-tools/sbin:/usr/bin:/usr/sbin:/bin:/sbin";
        let library_path = host_multiarch()
            .map(|arch| format!("/host-tools/lib:/lib/{arch}"))
            .unwrap_or_else(|| "/host-tools/lib".to_string());
        let mut environment = vec![
            ("PATH", path_env.to_string()),
            ("HOME", "/root".to_string()),
            ("TMPDIR", "/tmp".to_string()),
            ("LC_ALL", "C".to_string()),
            ("LANG", "C".to_string()),
            ("DEBIAN_FRONTEND", "noninteractive".to_string()),
            ("LD_LIBRARY_PATH", library_path),
            ("PORTALIS_STORE_ROOT", "/".to_string()),
            ("DPKG_ROOT", "/".to_string()),
            ("DPKG_MAINTSCRIPT_NAME", label.to_string()),
            ("DPKG_MAINTSCRIPT_PACKAGE", self.package_name.clone()),
        ];
        if host_dpkg_data {
            environment.push(("DPKG_DATADIR", "/host-tools/share/dpkg".to_string()));
        }
        if !perl_paths.is_empty() {
            environment.push(("PERL5LIB", perl_paths.join(":")));
        }
        for (key, value) in &environment {
            args_cmd.push("--setenv".into());
            args_cmd.push((*key).into());
            args_cmd.push(value.clone());
        }
        args_cmd.push("--chdir".into());
        args_cmd.push("/".into());
        args_cmd.push("--".into());
        args_cmd.push(shell.into());
        args_cmd.push(format!("/scripts/{main_name}"));
        args_cmd.extend(args.iter().cloned());
        let started = Instant::now();
        let status = if let Some(status) = self.run_native_script(
            &args_cmd,
            shell,
            &main_name,
            args,
            &environment,
            &log_file,
            label,
        )? {
            status
        } else {
            let bwrap = crate::util::trusted_program("bwrap")
                .ok_or_else(|| anyhow::anyhow!("bwrap is not available"))?;
            crate::say!(
                "lifecycle  fallback bubblewrap: native pstratum rootfs isolation was unavailable for package {}, script {label}",
                self.package_name
            );
            let mut command = if let Some(unshare) = unshare {
                let mut command = Command::new(unshare);
                command
                    .arg("--user")
                    .arg("--map-users=0:0:4294967295")
                    .arg("--map-groups=0:0:4294967295")
                    .arg("--")
                    .arg(&bwrap)
                    .args(&args_cmd);
                command
            } else {
                let mut command = Command::new(&bwrap);
                command.args(&args_cmd);
                command
            };
            let ownership = relax_stage_ownership(&self.stage_root)?;
            let status = command
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::from(log_handle.try_clone()?))
                .stderr(Stdio::from(log_handle))
                .status();
            restore_stage_ownership(&self.stage_root, &ownership)?;
            status.with_context(|| format!("starting bwrap for {label}"))?
        };
        let elapsed = started.elapsed();
        let log_text = fs::read_to_string(&log_file).unwrap_or_default();
        let actions = self.take_service_actions();
        for action in &actions {
            crate::say!("service request intercepted: {action}");
        }
        if !status.success() {
            let tail: String = log_text
                .lines()
                .rev()
                .take(12)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            bail!(
                "package script {label} failed (status {:?}, {:?}):\n{}",
                status.code(),
                elapsed,
                tail
            );
        }
        self.apply_recorded_ownership()?;
        crate::say!("lifecycle  script {label} {}ms", elapsed.as_millis());
        Ok(())
    }

    fn materialize_cas_runtime(
        &self,
        spec: &mut crate::runtime::isolation::RootfsSpec,
        shell: &str,
    ) -> Result<()> {
        use crate::runtime::isolation::BindMount;
        use std::collections::HashSet;
        let cas = crate::store::cas::CasStore::new(self.cas_root.clone());
        cas.ensure_private_storage()?;
        let view = self
            ._work
            .path()
            .join(format!("cas-runtime-{}", self.script_counter));
        fs::create_dir_all(&view)?;
        let mut queue: Vec<PathBuf> = Vec::new();
        if let Some(host) = guest_to_host(spec, shell) {
            queue.push(host);
        }
        let mut seen = HashSet::new();
        let mut overrides = Vec::new();
        let mut counter = 0usize;
        while let Some(candidate) = queue.pop() {
            let host = match fs::canonicalize(&candidate) {
                Ok(path) => path,
                Err(_) => continue,
            };
            if !host.is_file() || !seen.insert(host.clone()) {
                continue;
            }
            let Some(guest) = host_to_guest(spec, &host) else {
                continue;
            };
            let metadata = fs::metadata(&host)?;
            if metadata.file_type().is_file() {
                let digest = cas.add_file(&host)?;
                counter += 1;
                let destination = view.join(format!("{counter}"));
                let mode = metadata.mode() & 0o7777;
                cas.copy_verified_to(&digest, &destination, mode)?;
                overrides.push(BindMount {
                    source: destination,
                    target: guest,
                    readonly: true,
                });
            }
            if let Some(info) = crate::elf::elf_info(&host) {
                if let Some(interpreter) = info.interpreter {
                    queue.push(PathBuf::from(interpreter));
                }
                let candidates = crate::elf::ldconfig_library_candidates();
                for needed in info.needed {
                    let base = Path::new(&needed)
                        .file_name()
                        .and_then(|part| part.to_str())
                        .unwrap_or(&needed);
                    if let Some(path) = crate::elf::find_ldconfig_library(
                        &candidates,
                        &needed,
                        base,
                        info.bits,
                        info.machine,
                    ) {
                        queue.push(path);
                    }
                }
            }
        }
        spec.binds.extend(overrides);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn run_native_script(
        &self,
        args_cmd: &[String],
        shell: &str,
        main_name: &str,
        script_args: &[String],
        environment: &[(&str, String)],
        log_file: &Path,
        label: &str,
    ) -> Result<Option<std::process::ExitStatus>> {
        let parent = self._work.path().join("native-rootfs");
        fs::create_dir_all(&parent)?;
        let mut spec = match rootfs_from_bwrap_args(args_cmd, &parent) {
            Ok(spec) => spec,
            Err(error) => {
                crate::say!(
                    "lifecycle  fallback bubblewrap: cannot describe native rootfs for package {}, script {label}: {error:#}",
                    self.package_name
                );
                return Ok(None);
            }
        };
        if let Err(error) = self.materialize_cas_runtime(&mut spec, shell) {
            crate::say!(
                "lifecycle  fallback bubblewrap: CAS host runtime materialization failed for package {}, script {label}: {error:#}",
                self.package_name
            );
            return Ok(None);
        }
        let config = crate::runtime::isolation::IsolationConfig::rootfs(spec, true);
        let isolation = match crate::runtime::isolation::Isolation::create(config) {
            Ok(isolation) => isolation,
            Err(error) => {
                crate::say!(
                    "lifecycle  fallback bubblewrap: cannot create pstratum isolation for package {}, script {label}: {error:#}",
                    self.package_name
                );
                return Ok(None);
            }
        };
        let mut command_args = vec![format!("/scripts/{main_name}")];
        command_args.extend(script_args.iter().cloned());
        let os_args: Vec<std::ffi::OsString> = command_args.into_iter().map(Into::into).collect();
        let mut command = match isolation.command(Path::new(shell), &os_args) {
            Ok(command) => command,
            Err(error) => {
                crate::say!(
                    "lifecycle  fallback bubblewrap: cannot prepare pstratum isolation command for package {}, script {label}: {error:#}",
                    self.package_name
                );
                return Ok(None);
            }
        };
        command.env_clear();
        for (key, value) in environment {
            command.env(key, value);
        }
        let log = fs::OpenOptions::new().append(true).open(log_file)?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log));
        let ownership = relax_stage_ownership(&self.stage_root)?;
        let result = match command.spawn() {
            Ok(mut child) => isolation.wait(&mut child),
            Err(error) => Err(error.into()),
        };
        restore_stage_ownership(&self.stage_root, &ownership)?;
        isolation.destroy()?;
        match result {
            Ok(status) => Ok(Some(status)),
            Err(error) => {
                crate::say!(
                    "lifecycle  fallback bubblewrap: pstratum isolation failed to start for package {}, script {label}: {error:#}",
                    self.package_name
                );
                Ok(None)
            }
        }
    }

    fn apply_recorded_ownership(&mut self) -> Result<()> {
        let path = self.runlog.join("ownership.log");
        let text = fs::read_to_string(&path).unwrap_or_default();
        if text.trim().is_empty() {
            return Ok(());
        }
        let passwd = identity_database(&self.stage_root, "etc/passwd", "/etc/passwd")?;
        let group = identity_database(&self.stage_root, "etc/group", "/etc/group")?;
        for line in text.lines() {
            let mut parts = line.splitn(4, '\t');
            let action = parts.next().unwrap_or("");
            let recursive = parts.next() == Some("1");
            let spec = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            if target.is_empty()
                || !target.starts_with('/')
                || target.chars().any(char::is_control)
                || target.split('/').any(|part| part == "..")
            {
                anyhow::bail!("package script requested an invalid chown path: {target:?}");
            }
            let destination = self.stage_root.join(target.trim_start_matches('/'));
            if fs::symlink_metadata(&destination).is_err() {
                continue;
            }
            ensure_stage_parent_confined(&self.stage_root, &destination)?;
            let (uid, gid) = resolve_ownership(action, spec, &passwd, &group)?;
            apply_ownership(&destination, uid, gid, recursive)?;
        }
        fs::write(&path, b"")?;
        Ok(())
    }

    fn take_service_actions(&mut self) -> Vec<String> {
        let path = self.runlog.join("service-actions.log");
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            return self.service_actions.clone();
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return self.service_actions.clone();
        }
        if let Ok(text) = fs::read_to_string(&path) {
            let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
            self.service_actions.append(&mut lines);
            if let Ok(file) = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)
            {
                let _ = file.set_len(0);
            }
        }
        self.service_actions.clone()
    }
}

fn relax_stage_ownership(stage_root: &Path) -> Result<Vec<(std::path::PathBuf, u32, u32)>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    fn walk(directory: &Path, saved: &mut Vec<(std::path::PathBuf, u32, u32)>) -> Result<()> {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.uid() != 0 {
                saved.push((path.clone(), metadata.uid(), metadata.gid()));
                let c_path = CString::new(path.as_os_str().as_bytes())?;
                if unsafe { libc::lchown(c_path.as_ptr(), 0, metadata.gid()) } != 0 {
                    anyhow::bail!(
                        "cannot prepare staged ownership for scripts at {}: {}",
                        path.display(),
                        std::io::Error::last_os_error()
                    );
                }
            }
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                walk(&path, saved)?;
            }
        }
        Ok(())
    }
    let mut saved = Vec::new();
    if unsafe { libc::geteuid() } == 0 {
        walk(stage_root, &mut saved)?;
    }
    Ok(saved)
}

fn ensure_stage_parent_confined(stage_root: &Path, path: &Path) -> Result<()> {
    let root = fs::canonicalize(stage_root)
        .with_context(|| format!("resolving stage root {}", stage_root.display()))?;
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("staged path has no parent: {}", path.display()))?;
    let canonical_parent = fs::canonicalize(parent)
        .with_context(|| format!("resolving staged parent {}", parent.display()))?;
    if !canonical_parent.starts_with(&root) {
        anyhow::bail!(
            "staged ownership path {} escapes the stage root through a symlink",
            path.display()
        );
    }
    Ok(())
}

fn restore_stage_ownership(
    stage_root: &Path,
    saved: &[(std::path::PathBuf, u32, u32)],
) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    for (path, uid, gid) in saved {
        if fs::symlink_metadata(path).is_err() {
            continue;
        }
        if ensure_stage_parent_confined(stage_root, path).is_err() {
            continue;
        }
        let c_path = CString::new(path.as_os_str().as_bytes())?;
        if unsafe { libc::lchown(c_path.as_ptr(), *uid, *gid) } != 0 {
            anyhow::bail!(
                "cannot restore staged ownership after script at {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            );
        }
    }
    Ok(())
}

fn add_bind(args: &mut Vec<String>, source: &Path, target: &str, read_only: bool) {
    args.push("--dir".into());
    args.push(target.to_string());
    args.push(if read_only { "--ro-bind" } else { "--bind" }.into());
    args.push(source.to_string_lossy().to_string());
    args.push(target.to_string());
}

fn identity_database(stage_root: &Path, target: &str, host_path: &str) -> Result<String> {
    let stage = super::accounts::read_store_text(stage_root, target)?.unwrap_or_default();
    let host = fs::read_to_string(host_path).unwrap_or_default();
    match (stage.trim().is_empty(), host.trim().is_empty()) {
        (true, _) => Ok(host),
        (false, true) => Ok(stage),
        (false, false) => Ok(format!("{stage}\n{host}")),
    }
}

fn lookup_id(entries: &str, name: &str, id_index: usize) -> Option<u32> {
    if let Ok(value) = name.parse::<u32>() {
        return Some(value);
    }
    for line in entries.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.first().copied() == Some(name) {
            return fields.get(id_index).and_then(|value| value.parse().ok());
        }
    }
    None
}

fn resolve_ownership(
    action: &str,
    spec: &str,
    passwd: &str,
    group: &str,
) -> Result<(Option<u32>, Option<u32>)> {
    if action == "g" {
        let gid = lookup_id(group, spec, 2)
            .ok_or_else(|| anyhow::anyhow!("package script referenced unknown group {spec}"))?;
        return Ok((None, Some(gid)));
    }
    let (owner_spec, group_spec) = match spec.split_once(':') {
        Some((owner, group)) => (owner, Some(group)),
        None => (spec, None),
    };
    let owner_entry = if owner_spec.is_empty() {
        None
    } else {
        let uid = lookup_id(passwd, owner_spec, 2).ok_or_else(|| {
            anyhow::anyhow!("package script referenced unknown user {owner_spec}")
        })?;
        let primary_gid = lookup_id(passwd, owner_spec, 3);
        Some((uid, primary_gid))
    };
    let uid = owner_entry.map(|(uid, _)| uid);
    let gid = match group_spec {
        Some("") => owner_entry.and_then(|(_, gid)| gid),
        Some(name) => Some(
            lookup_id(group, name, 2)
                .ok_or_else(|| anyhow::anyhow!("package script referenced unknown group {name}"))?,
        ),
        None => None,
    };
    if uid.is_none() && gid.is_none() {
        anyhow::bail!("package script requested an empty chown specification");
    }
    Ok((uid, gid))
}

fn apply_ownership(path: &Path, uid: Option<u32>, gid: Option<u32>, recursive: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    let apply = |target: &Path| -> Result<()> {
        std::os::unix::fs::lchown(target, uid, gid)
            .with_context(|| format!("setting ownership on {}", target.display()))
    };
    apply(path)?;
    if recursive && metadata.is_dir() && !metadata.file_type().is_symlink() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            apply_ownership(&entry.path(), uid, gid, true)?;
        }
    }
    Ok(())
}

fn host_multiarch() -> Option<String> {
    let candidate = match std::env::consts::ARCH {
        "x86_64" => "x86_64-linux-gnu",
        "aarch64" => "aarch64-linux-gnu",
        "arm" => "arm-linux-gnueabihf",
        _ => return None,
    };
    if Path::new(&format!("/lib/{candidate}")).is_dir()
        || Path::new(&format!("/usr/lib/{candidate}")).is_dir()
    {
        return Some(candidate.to_string());
    }
    None
}

fn multiarch_dirs() -> Vec<&'static str> {
    let mut dirs = Vec::new();
    match std::env::consts::ARCH {
        "x86_64" => dirs.push("x86_64-linux-gnu"),
        "aarch64" => dirs.push("aarch64-linux-gnu"),
        "arm" => dirs.push("arm-linux-gnueabihf"),
        _ => {}
    }
    dirs
}

struct HostLoader {
    source: PathBuf,
    target: String,
}

fn host_loader(multiarch: &[&str]) -> Option<HostLoader> {
    let mut candidates: Vec<(PathBuf, String)> = Vec::new();
    for arch in multiarch {
        let name = match *arch {
            "x86_64-linux-gnu" => "ld-linux-x86-64.so.2",
            "aarch64-linux-gnu" => "ld-linux-aarch64.so.1",
            "arm-linux-gnueabihf" => "ld-linux-armhf.so.3",
            _ => continue,
        };
        let direct = PathBuf::from(format!("/lib/{name}"));
        let libdir = PathBuf::from(format!("/usr/lib/{arch}/{name}"));
        let source = if direct.exists() {
            direct.canonicalize().ok()?
        } else if libdir.exists() {
            libdir.canonicalize().ok()?
        } else {
            continue;
        };
        let target = if Path::new("/lib64").exists() && *arch == "x86_64-linux-gnu" {
            format!("/lib64/{name}")
        } else {
            format!("/lib/{name}")
        };
        candidates.push((source, target));
    }
    candidates
        .into_iter()
        .next()
        .map(|(source, target)| HostLoader { source, target })
}

fn interpreter_path(interpreter: Option<&str>) -> Result<String> {
    let Some(line) = interpreter else {
        return Ok("/host-tools/bin/sh".to_string());
    };
    let line = line.trim();
    let line = line.strip_prefix("#!").unwrap_or(line);
    let mut words = line.split_whitespace();
    let Some(first) = words.next() else {
        return Ok("/host-tools/bin/sh".to_string());
    };
    let program = if first == "/usr/bin/env" {
        words.find(|word| !word.starts_with('-')).unwrap_or("sh")
    } else {
        first
    };
    match program {
        "sh" | "/bin/sh" | "/usr/bin/sh" | "dash" | "/bin/dash" | "/usr/bin/dash" => {
            Ok("/host-tools/bin/sh".to_string())
        }
        "bash" | "/bin/bash" | "/usr/bin/bash" => Ok("/host-tools/bin/bash".to_string()),
        other => {
            let name = Path::new(other)
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or(other);
            if Path::new(&format!("/usr/bin/{name}")).is_file()
                || Path::new(&format!("/usr/sbin/{name}")).is_file()
            {
                Ok(format!("/host-tools/bin/{name}"))
            } else {
                bail!("unsupported package script interpreter: {other}")
            }
        }
    }
}

#[cfg(test)]
mod tests;
