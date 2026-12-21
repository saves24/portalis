use super::*;
use crate::store::plan::{PackageMetadata, PlanEntry, PlanEntryOrigin, StorePlan};

fn plan_with_declaration(body: &str) -> StorePlan {
    StorePlan {
        metadata: PackageMetadata {
            name: "x".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![PlanEntry {
            source: std::path::PathBuf::new(),
            target: "/usr/lib/portalis/group.toml".into(),
            host_path: None,
            package: None,
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o644,
            kind: PlanEntryKind::File {
                sha256: body.into(),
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
fn different_group_declarations_are_not_a_view_conflict() {
    let a = plan_with_declaration("main");
    let b = plan_with_declaration("support");
    assert!(conflicts(&[
        MemberPlan {
            software: "a",
            plan: &a
        },
        MemberPlan {
            software: "b",
            plan: &b
        }
    ])
    .is_empty());
}
