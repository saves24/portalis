use super::*;
use crate::store::plan::{PackageMetadata, PlanEntry, PlanEntryOrigin, StorePlan};

fn plan(entries: Vec<(&str, PlanEntryKind, u32)>) -> StorePlan {
    StorePlan {
        metadata: PackageMetadata {
            name: "x".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: entries
            .into_iter()
            .map(|(target, kind, mode)| PlanEntry {
                source: std::path::PathBuf::new(),
                target: target.into(),
                host_path: None,
                package: None,
                original_mode: None,
                original_capability: None,
                identity: None,
                mode,
                kind,
                origin: PlanEntryOrigin::Package,
            })
            .collect(),
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: BTreeMap::new(),
        hardlinks: BTreeMap::new(),
    }
}

fn file(sha: &str) -> PlanEntryKind {
    PlanEntryKind::File { sha256: sha.into() }
}

#[test]
fn identical_files_and_directories_are_equivalent() {
    let a = plan(vec![
        ("/usr/bin/tool", file("aa"), 0o755),
        ("/usr/lib", PlanEntryKind::Directory, 0o755),
    ]);
    let b = plan(vec![
        ("/usr/bin/tool", file("aa"), 0o755),
        ("/usr/lib", PlanEntryKind::Directory, 0o755),
    ]);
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

#[test]
fn differing_content_type_and_mode_conflict() {
    let a = plan(vec![("/usr/bin/tool", file("aa"), 0o755)]);
    let b = plan(vec![("/usr/bin/tool", file("bb"), 0o755)]);
    assert_eq!(
        conflicts(&[
            MemberPlan {
                software: "a",
                plan: &a
            },
            MemberPlan {
                software: "b",
                plan: &b
            }
        ])
        .len(),
        1
    );
    let c = plan(vec![("/usr/bin/tool", PlanEntryKind::Directory, 0o755)]);
    assert_eq!(
        conflicts(&[
            MemberPlan {
                software: "a",
                plan: &a
            },
            MemberPlan {
                software: "c",
                plan: &c
            }
        ])
        .len(),
        1
    );
}

#[test]
fn symlink_resolution_stays_inside_the_view_and_detects_loops() {
    let a = plan(vec![
        ("/usr/bin/tool", file("aa"), 0o755),
        (
            "/usr/bin/link",
            PlanEntryKind::Symlink {
                target: "/usr/bin/tool".into(),
            },
            0o777,
        ),
        (
            "/usr/bin/rel",
            PlanEntryKind::Symlink {
                target: "tool".into(),
            },
            0o777,
        ),
        (
            "/usr/bin/loop",
            PlanEntryKind::Symlink {
                target: "/usr/bin/loop".into(),
            },
            0o777,
        ),
    ]);
    let set = collect_entries(&[MemberPlan {
        software: "a",
        plan: &a,
    }])
    .map_err(|c| format!("{c:?}"))
    .unwrap();
    assert_eq!(set.resolve("/usr/bin/link").unwrap(), "/usr/bin/tool");
    assert_eq!(set.resolve("/usr/bin/rel").unwrap(), "/usr/bin/tool");
    assert!(set.resolve("/usr/bin/loop").is_err());
    assert_eq!(
        conflicts(&[MemberPlan {
            software: "a",
            plan: &a
        }])
        .len(),
        1
    );
}
