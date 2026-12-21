//! Runtime availability derived from persisted store metadata.

use crate::paths::Paths;

use super::plan::StorePlan;

pub(crate) fn unavailable_reasons(paths: &Paths, plan: &StorePlan) -> Vec<String> {
    let mut reasons = Vec::new();
    if !super::launcher::runtime_available(paths) {
        reasons.push("store runtime pstratum is not available".to_string());
    }
    let lifecycle_pending = plan
        .package_lifecycle
        .iter()
        .any(|lifecycle| !lifecycle.scripts.is_empty() || !lifecycle.triggers.is_empty());
    if lifecycle_pending && !super::lifecycle::runtime_available() {
        reasons.push("package lifecycle isolation runtime is not available".to_string());
    }
    reasons
}

#[cfg(test)]
mod tests;
