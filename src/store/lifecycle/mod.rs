//! Package lifecycle inspection and isolated execution.

mod ownership;
mod reconcile;
mod sandbox;
mod sandbox_invoke;
mod scripts;
mod types;

pub(crate) use scripts::{
    copy_store_root, execute_install, run_old_upgrade_lifecycle, run_remove_lifecycle,
    runtime_available, LifecycleMode,
};
pub(crate) use types::{
    inspect_alpine, inspect_arch, inspect_debian, inspect_rpm_lifecycle, LifecycleScript,
    PackageFormat, PackageLifecycle, TriggerDecl,
};
