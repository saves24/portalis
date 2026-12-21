use super::*;
use crate::paths::Paths;
use crate::store::plan::{PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};
use std::collections::BTreeMap;

fn plan_with_entry(mode: u32, original_mode: Option<u32>) -> StorePlan {
    StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![PlanEntry {
            source: std::path::PathBuf::new(),
            target: "/usr/bin/app".into(),
            host_path: None,
            package: Some("app".into()),
            original_mode,
            original_capability: None,
            identity: None,
            mode,
            kind: PlanEntryKind::File {
                sha256: "0".repeat(64),
            },
            origin: PlanEntryOrigin::Package,
        }],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: BTreeMap::new(),
        hardlinks: BTreeMap::new(),
    }
}

#[test]
fn missing_runtime_and_preserved_privileged_metadata_are_reported() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let ordinary = plan_with_entry(0o755, None);
    let reasons = unavailable_reasons(&paths, &ordinary);
    assert!(
        reasons.iter().any(|reason| reason.contains("pstratum")),
        "{reasons:?}"
    );
    let privileged = plan_with_entry(0o755, Some(0o6755));
    let reasons = unavailable_reasons(&paths, &privileged);
    assert!(!reasons
        .iter()
        .any(|reason| reason.contains("privileged metadata")));
}

#[test]
fn runtime_ready_is_empty_only_when_no_unavailable_feature_exists() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    crate::runtime::backend::install_test_runtime(&paths).unwrap();
    let ordinary = plan_with_entry(0o755, None);
    assert!(unavailable_reasons(&paths, &ordinary).is_empty());
    let privileged = plan_with_entry(0o755, Some(0o4755));
    assert!(unavailable_reasons(&paths, &privileged).is_empty());
}
