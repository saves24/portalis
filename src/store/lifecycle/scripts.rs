//! Lifecycle execution, hooks and format-specific scripts.

use anyhow::{bail, Context, Result};
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::time::Instant;

use super::reconcile::{align_stage_var_dirs, command_compat_links, reconcile_plan};
use super::sandbox::Sandbox;
use super::types::*;

#[derive(Clone, Copy, Debug)]
pub(super) enum Operation {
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

pub(super) fn require_lifecycle_runtime(
    operation: &str,
    lifecycle: &PackageLifecycle,
) -> Result<()> {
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
        let closed = crate::archive::close_absolute_links_at(stage_root, &paths.target_root())?;
        if closed > 0 {
            reconcile_plan(plan, stage_root)?;
        }
        return Ok(());
    };
    if lifecycle.scripts.is_empty() && lifecycle.triggers.is_empty() {
        let closed = crate::archive::close_absolute_links_at(stage_root, &paths.target_root())?;
        if closed > 0 {
            reconcile_plan(plan, stage_root)?;
        }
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
    crate::archive::close_absolute_links_at(stage_root, &paths.target_root())?;
    align_stage_var_dirs(paths, plan, stage_root)?;
    let files_started = Instant::now();
    reconcile_plan(plan, stage_root)?;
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
            sandbox.set_debconf(&lifecycle.name, lifecycle.templates.as_deref());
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
    match lifecycle.format {
        PackageFormat::Debian => {
            sandbox.set_debconf(&lifecycle.name, lifecycle.templates.as_deref());
        }
        PackageFormat::Rpm | PackageFormat::Arch | PackageFormat::Alpine => {}
    }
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

pub(super) fn format_name(format: PackageFormat) -> &'static str {
    match format {
        PackageFormat::Debian => "debian",
        PackageFormat::Rpm => "rpm",
        PackageFormat::Arch => "arch",
        PackageFormat::Alpine => "alpine",
    }
}

pub(super) fn run_format_lifecycle(
    sandbox: &mut Sandbox,
    lifecycle: &PackageLifecycle,
    operation: Operation,
    old_version: Option<&str>,
    report: &mut dyn FnMut(&str),
) -> Result<()> {
    match lifecycle.format {
        PackageFormat::Debian => {
            sandbox.set_debconf(&lifecycle.name, lifecycle.templates.as_deref());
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

pub(super) fn run_rpm_triggers(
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

pub(super) fn run_arch_hooks(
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
