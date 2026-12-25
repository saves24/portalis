//! Deterministic fingerprinting of store plans.

use super::StorePlan;
use crate::store::host::HostPackage;

/// Returns a 64-character lowercase hex SHA-256 over a canonical serialization of the plan.
pub(crate) fn plan_fingerprint(plan: &StorePlan) -> String {
    let mut canonical = plan.clone();
    canonical.entries.sort_by(|left, right| {
        left.target
            .cmp(&right.target)
            .then_with(|| format!("{:?}", left.kind).cmp(&format!("{:?}", right.kind)))
    });
    canonical.packages.sort_by(|left: &HostPackage, right| {
        let left_depends = serde_json::to_vec(&left.depends).unwrap_or_default();
        let right_depends = serde_json::to_vec(&right.depends).unwrap_or_default();
        left.name
            .cmp(&right.name)
            .then_with(|| left.version.cmp(&right.version))
            .then_with(|| left_depends.cmp(&right_depends))
    });
    let bytes = serde_json::to_vec(&canonical).expect("serializing the canonical plan");
    crate::util::sha256_bytes(&bytes)
}
