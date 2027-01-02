//! Format-specific lifecycle execution.

use anyhow::Result;

use super::sandbox::Sandbox;
use super::scripts::Operation;
use super::types::*;

pub(super) fn format_name(format: PackageFormat) -> &'static str {
    match format {
        PackageFormat::Deb => "debian",
        PackageFormat::Rpm => "rpm",
        PackageFormat::Arch => "arch",
    }
}

pub(super) fn run_format_lifecycle(
    sandbox: &mut Sandbox,
    lifecycle: &PackageLifecycle,
    operation: Operation,
    old_version: Option<&str>,
    report: &mut dyn FnMut(&str),
) -> Result<()> {
    for trigger in &lifecycle.triggers {
        if matches!(
            trigger.kind.as_str(),
            TRIGGER_KIND_RPM_FILE | TRIGGER_KIND_RPM_TRANSFILE | TRIGGER_KIND_ARCH_HOOK
        ) {
            crate::util::warn(format_args!(
                "lifecycle trigger/hook {} {} is not supported; continuing with the remaining scripts",
                format_name(lifecycle.format),
                trigger.name
            ));
        }
    }
    match lifecycle.format {
        PackageFormat::Deb => {
            sandbox.set_debconf(&lifecycle.name, lifecycle.templates.as_deref());
            let script = |name: &str| lifecycle.script(name);
            sandbox.set_debconf_config(script("config"))?;
            if matches!(operation, Operation::Install | Operation::Upgrade)
                && !sandbox.host_debconf()
            {
                if let Some(config) = script("config") {
                    let config_args: Vec<String> = match operation {
                        Operation::Install => vec!["configure".to_string()],
                        Operation::Upgrade => vec![
                            "configure".to_string(),
                            old_version.unwrap_or("").to_string(),
                        ],
                        Operation::Remove => unreachable!("config only runs on install/upgrade"),
                    };
                    sandbox.run_script(config, &config_args, None)?;
                }
            }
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
                    if let Some(script) = lifecycle.script("preun") {
                        sandbox.run_script(script, &arg, None)?;
                    }
                    if let Some(script) = lifecycle.script("postun") {
                        sandbox.run_script(script, &arg, None)?;
                    }
                    run_rpm_triggers(sandbox, lifecycle, &arg)?;
                }
            }
        }
        PackageFormat::Arch => {
            if let Some(install) = lifecycle.script(".INSTALL") {
                let (function, args): (&str, Vec<String>) = match operation {
                    Operation::Install => ("pre_install", vec![lifecycle.version.clone()]),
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
        if trigger.kind != TRIGGER_KIND_RPM {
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
