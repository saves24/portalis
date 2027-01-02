//! Lifecycle staging preparation.

use super::*;

pub(super) fn prepare_lifecycle(
    paths: &crate::paths::Paths,
    lifecycle: &PackageLifecycle,
    runtime_label: &str,
) -> Result<bool> {
    if !paths.allows_lifecycle_hooks() {
        crate::util::warn(format_args!(
            "user scope cannot run system package lifecycle hooks for {} {}; skipping lifecycle scripts",
            lifecycle.name, lifecycle.version
        ));
        return Ok(false);
    }
    if super::super::lifecycle_is_cross_format(lifecycle.format) {
        super::super::validate_cross_format_lifecycle_entry(paths, lifecycle)?;
    }
    for trigger in lifecycle
        .triggers
        .iter()
        .filter(|trigger| trigger.kind.starts_with("unsupported-"))
    {
        crate::util::warn(format_args!(
            "package {} {} carries unsupported lifecycle trigger {} ({}); continuing without it",
            lifecycle.name, lifecycle.version, trigger.kind, trigger.name
        ));
    }
    if !super::super::lifecycle_has_effective_hooks(lifecycle) {
        return Ok(false);
    }
    super::super::ensure_lifecycle_scope(paths)?;
    require_lifecycle_runtime(runtime_label, lifecycle)
}
