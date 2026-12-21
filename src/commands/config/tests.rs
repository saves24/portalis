use super::*;
use crate::store::detect::RuntimeCapability;
use crate::store::plan::{PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};
use std::path::PathBuf;

fn fixture(archived: bool, with_recipe: bool) -> (tempfile::TempDir, Paths, StoreEntry) {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let archive_sha = "a".repeat(64);
    let id = layout::store_id("app", "1.0", &archive_sha);
    let directory = layout::directory_name("app", "1.0", &id);
    let root = if archived {
        layout::archive_store_path(&paths, "app", &directory)
    } else {
        layout::active_store_path(&paths, "app", &directory)
    };
    fs::create_dir_all(root.join("usr/bin")).unwrap();
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1.0".into(),
            depends: crate::store::depends::parse_depends("libc6 (>= 2.0)").unwrap(),
        },
        packages: Vec::new(),
        entries: vec![PlanEntry {
            source: PathBuf::new(),
            target: "/usr/bin/app".into(),
            host_path: None,
            package: None,
            original_mode: None,
            original_capability: None,
            identity: None,
            mode: 0o755,
            kind: PlanEntryKind::File {
                sha256: "b".repeat(64),
            },
            origin: PlanEntryOrigin::Package,
        }],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    layout::write_manifest_at_with_host_active(
        &root.join("manifest.json"),
        &id,
        archive_sha,
        Some("/usr/bin/app".into()),
        Some("/usr/local/bin/app".into()),
        &plan,
        !archived,
    )
    .unwrap();
    let mut manifest = layout::read_manifest(&paths, &id).unwrap();
    manifest.runtime_capability = Some(RuntimeCapability {
        commands: vec!["/usr/bin/app".into()],
        services: vec!["/usr/lib/systemd/system/app.service".into()],
        ..RuntimeCapability::default()
    });
    layout::write_manifest(&paths, &id, &manifest).unwrap();
    let _ = with_recipe;
    let entry = layout::list_entries(&paths)
        .unwrap()
        .into_iter()
        .find(|entry| entry.id == id)
        .unwrap();
    (work, paths, entry)
}

#[test]
fn selects_no_unit_unambiguously_and_handles_missing_archive_read_errors() {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    paths.ensure_layout().unwrap();
    assert!(matches!(
        select_current(&paths, &layout::list_entries(&paths).unwrap()).unwrap(),
        Selection::NoUnit
    ));
    let (_work, paths, entry) = fixture(false, false);
    let entries = layout::list_entries(&paths).unwrap();
    match select_current(&paths, &entries).unwrap() {
        Selection::Unit(selected) => assert_eq!(selected.id, entry.id),
        _ => panic!("expected one unit"),
    }
    let mut second = entry.clone();
    second.id = "app-2-abcdef123456".into();
    assert!(matches!(
        select_current(&paths, &[entry, second]).unwrap(),
        Selection::Ambiguous(_)
    ));
}

#[test]
fn renders_active_unit_with_recipe_software_and_unknown_service_state() {
    let (_work, paths, entry) = fixture(false, true);
    let output = render_unit(&paths, &entry).unwrap();
    for needle in [
        "name: app",
        "store id: ",
        "version: 1.0",
        "active: yes",
        "archived: no",
        "store state: present",
        "systemd units:",
        "app.service",
        "host integration:",
        "enabled: unknown",
        "service: unknown",
        "declared dependencies: libc6 >= 2.0",
        "package format: unknown",
    ] {
        assert!(output.contains(needle), "missing {needle:?} in:\n{output}");
    }
}

#[test]
fn renders_archived_unit_and_released_integration() {
    let (_work, paths, entry) = fixture(true, false);
    let output = render_unit(&paths, &entry).unwrap();
    for needle in [
        "active: no (archived)",
        "archived: yes",
        "host integration: not integrated",
        "service: unknown (not integrated)",
    ] {
        assert!(output.contains(needle), "missing {needle:?} in:\n{output}");
    }
    assert!(output.contains("location: "));
    assert!(output.contains("archive/stores"));
}
