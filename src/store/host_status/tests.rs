use super::*;
use crate::store::detect::RuntimeCapability;
use crate::store::layout::{HostIntegrationEntry, Manifest};
use crate::store::plan::{PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};

fn fixture(
    capability: Option<RuntimeCapability>,
    integrated: bool,
    unit_text: Option<&str>,
) -> (tempfile::TempDir, Paths, StoreEntry) {
    let work = tempfile::tempdir().unwrap();
    let paths = Paths::at(work.path());
    let root = paths.stores_dir().join("app").join("app-1-abc");
    std::fs::create_dir_all(&root).unwrap();
    if let Some(text) = unit_text {
        let unit = root.join("usr/lib/systemd/system/app.service");
        std::fs::create_dir_all(unit.parent().unwrap()).unwrap();
        std::fs::write(unit, text).unwrap();
    }
    let host_integration = if integrated {
        let logical = "/usr/local/lib/systemd/system/app.service";
        let host = paths.under_path(std::path::Path::new(logical));
        std::fs::create_dir_all(host.parent().unwrap()).unwrap();
        std::fs::write(&host, b"linked").unwrap();
        vec![HostIntegrationEntry {
            path: logical.into(),
            mode: 0o644,
            kind: PlanEntryKind::File {
                sha256: "0".repeat(64),
            },
        }]
    } else {
        Vec::new()
    };
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![
            PlanEntry {
                source: std::path::PathBuf::new(),
                target: "/usr/bin/app".into(),
                host_path: Some("/usr/bin/app".into()),
                package: Some("app".into()),
                original_mode: None,
                original_capability: None,
                identity: None,
                mode: 0o755,
                kind: PlanEntryKind::File {
                    sha256: "0".repeat(64),
                },
                origin: PlanEntryOrigin::Package,
            },
            PlanEntry {
                source: std::path::PathBuf::new(),
                target: "/usr/lib/systemd/system/app.service".into(),
                host_path: None,
                package: Some("app".into()),
                original_mode: None,
                original_capability: None,
                identity: None,
                mode: 0o644,
                kind: PlanEntryKind::File {
                    sha256: "0".repeat(64),
                },
                origin: PlanEntryOrigin::Package,
            },
        ],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let manifest = Manifest {
        id: "app-1-abc".into(),
        archive_sha256: "a".repeat(64),
        entry: Some("/usr/bin/app".into()),
        commands: Vec::new(),
        host_entry: None,
        plan,
        active: true,
        host_integration,
        runtime_capability: capability,
        dependency_layers: Vec::new(),
    };
    let entry = StoreEntry {
        id: manifest.id.clone(),
        manifest,
        path: root,
        archived: false,
    };
    (work, paths, entry)
}

fn service_capability() -> RuntimeCapability {
    RuntimeCapability {
        services: vec!["/usr/lib/systemd/system/app.service".into()],
        ..RuntimeCapability::default()
    }
}

#[test]
fn unknown_and_none_states_are_distinct() {
    let (_work, paths, entry) = fixture(None, false, None);
    assert_eq!(status(&paths, &entry), HostStatus::Unknown);
    let (_work, paths, entry) = fixture(Some(RuntimeCapability::default()), false, None);
    assert_eq!(status(&paths, &entry), HostStatus::None);
}

#[test]
fn active_pending_failed_and_unsupported_are_distinguished() {
    let text = "[Service]\nExecStart=/usr/bin/app\n";
    let (_work, paths, entry) = fixture(Some(service_capability()), true, Some(text));
    assert_eq!(status(&paths, &entry), HostStatus::Active);

    let (_work, paths, entry) = fixture(Some(service_capability()), false, Some(text));
    assert!(matches!(status(&paths, &entry), HostStatus::Pending(_)));

    let (_work, paths, entry) = fixture(Some(service_capability()), true, Some(text));
    std::fs::remove_file(paths.under_path(std::path::Path::new(
        "/usr/local/lib/systemd/system/app.service",
    )))
    .unwrap();
    assert!(matches!(status(&paths, &entry), HostStatus::Failed(_)));

    let prepared = "[Service]\nRestrictNamespaces=yes\nExecStart=/usr/bin/app\n";
    let (_work, paths, entry) = fixture(Some(service_capability()), false, Some(prepared));
    assert!(matches!(status(&paths, &entry), HostStatus::Pending(_)));

    let blocked = "[Service]\nRootDirectory=/srv/root\nExecStart=/usr/bin/app\n";
    let (_work, paths, entry) = fixture(Some(service_capability()), false, Some(blocked));
    assert!(matches!(status(&paths, &entry), HostStatus::Unsupported(_)));
}

#[test]
fn status_labels_match_listing_and_doctor_contract() {
    assert_eq!(HostStatus::Unknown.label(), "unknown");
    assert_eq!(HostStatus::None.label(), "none");
    assert_eq!(HostStatus::Active.label(), "active");
    assert_eq!(HostStatus::Pending(vec!["unit".into()]).label(), "pending");
    assert_eq!(HostStatus::Failed(vec!["unit".into()]).label(), "failed");
    assert_eq!(
        HostStatus::Unsupported(vec!["unit".into()]).label(),
        "unsupported"
    );
}
