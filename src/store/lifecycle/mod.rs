//! Package lifecycle inspection and isolated execution.

mod format;
mod host;
mod inspect;
mod ownership;
mod reconcile;
mod sandbox;
mod sandbox_invoke;
mod scripts;
mod shims;
mod types;


pub(crate) use inspect::{inspect_arch, inspect_debian, inspect_rpm_lifecycle};

pub(crate) use scripts::{
    copy_store_root, execute_install, run_old_upgrade_lifecycle, run_remove_lifecycle,
    runtime_available, LifecycleMode,
};
pub(crate) use types::{
    LifecycleScript, PackageFormat, PackageLifecycle, TriggerDecl, TRIGGER_KIND_RPM,
    TRIGGER_KIND_UNSUPPORTED_RPM,
};


/// Ensures the active scope may run system package lifecycle hooks.
pub(crate) fn ensure_lifecycle_scope(paths: &crate::paths::Paths) -> anyhow::Result<()> {
    if !paths.allows_lifecycle_hooks() {
        crate::util::warn(format_args!(
            "user scope cannot run system package lifecycle hooks; skipping lifecycle scripts"
        ));
    }
    Ok(())
}

/// Returns true when the lifecycle's package format differs from the native
/// package database format of this system.
pub(crate) fn lifecycle_is_cross_format(format: PackageFormat) -> bool {
    crate::distro::native_package_format() != Some(format)
}

/// Returns true when the lifecycle declares hooks that actually need to run:
/// non-empty scripts, or triggers that are not malformed `unsupported-*`
/// marker kinds.
pub(crate) fn lifecycle_has_effective_hooks(lifecycle: &PackageLifecycle) -> bool {
    !lifecycle.scripts.is_empty()
        || lifecycle
            .triggers
            .iter()
            .any(|trigger| !trigger.kind.starts_with("unsupported-"))
}

/// Validates a single lifecycle entry: the active scope must allow lifecycle
/// hooks (system scope yes, user scope no). Cross-format scripts and triggers
/// are allowed and run through the normal lifecycle path.
pub(crate) fn validate_cross_format_lifecycle_entry(
    paths: &crate::paths::Paths,
    lifecycle: &PackageLifecycle,
) -> anyhow::Result<()> {
    if lifecycle_is_cross_format(lifecycle.format)
        && (!lifecycle.scripts.is_empty() || !lifecycle.triggers.is_empty())
    {
        crate::util::warn(format_args!(
            "cross-format lifecycle scripts/triggers for {} {} are running without target distribution compatibility; installation continues",
            format::format_name(lifecycle.format),
            lifecycle.name
        ));
    }
    ensure_lifecycle_scope(paths)?;
    Ok(())
}

/// Validates lifecycle scripts/triggers carried by packages against the
/// active scope, rejecting trigger/hook declarations that only plain
/// lifecycle scripts can satisfy.
pub(crate) fn validate_cross_format_lifecycle(
    paths: &crate::paths::Paths,
    plan: &crate::store::plan::StorePlan,
) -> anyhow::Result<()> {
    for lifecycle in &plan.package_lifecycle {
        validate_cross_format_lifecycle_entry(paths, lifecycle)?;
    }
    Ok(())
}
