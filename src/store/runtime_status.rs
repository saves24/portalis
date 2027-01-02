//! Checks whether the lifecycle isolation runtime is available.

use super::plan::StorePlan;

pub(crate) fn unavailable_reasons(plan: &StorePlan) -> Vec<String> {
    let mut reasons = Vec::new();
    let lifecycle_pending = plan
        .package_lifecycle
        .iter()
        .any(crate::store::lifecycle::lifecycle_has_effective_hooks);
    if lifecycle_pending && !super::lifecycle::runtime_available() {
        reasons.push("package lifecycle isolation runtime is not available".to_string());
    }
    reasons
}
