use super::*;
use crate::store::plan::{PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};

fn entry(target: &str, mode: u32) -> PlanEntry {
    PlanEntry {
        source: std::path::PathBuf::new(),
        target: target.into(),
        host_path: None,
        package: Some("app".into()),
        original_mode: None,
        original_capability: None,
        identity: None,
        mode,
        kind: PlanEntryKind::File {
            sha256: "0".repeat(64),
        },
        origin: PlanEntryOrigin::Package,
    }
}

#[test]
fn detects_symlinked_command_names_without_canonicalizing() {
    let mut file = entry("/usr/bin/busybox", 0o755);
    file.origin = PlanEntryOrigin::Package;
    file.package = Some("busybox".into());
    let mut link = entry("/usr/bin/ls", 0o777);
    link.kind = PlanEntryKind::Symlink {
        target: "/usr/bin/busybox".into(),
    };
    link.origin = PlanEntryOrigin::Package;
    link.package = Some("busybox".into());
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "busybox".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![file, link],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let capability = inspect(&plan);
    assert!(capability.commands.iter().any(|path| path == "/usr/bin/ls"));
    assert!(capability
        .commands
        .iter()
        .any(|path| path == "/usr/bin/busybox"));
    assert_eq!(capability.commands.len(), 2);
}

#[test]
fn detects_system_integration_capabilities_from_payload() {
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![
            entry("/usr/lib/systemd/system/demo.service", 0o644),
            entry("/usr/lib/systemd/system/demo.target", 0o644),
            entry("/usr/lib/sysusers.d/demo.conf", 0o644),
            entry("/usr/lib/tmpfiles.d/demo.conf", 0o644),
            entry("/usr/lib/udev/rules.d/99-demo.rules", 0o644),
            entry("/usr/share/dbus-1/system.d/demo.conf", 0o644),
            entry("/lib/firmware/demo.bin", 0o644),
            entry("/usr/lib/modules/demo.ko", 0o644),
            entry("/usr/lib/systemd/systemd", 0o755),
        ],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let capability = inspect(&plan);
    assert!(capability
        .services
        .iter()
        .any(|path| path.ends_with("demo.service")));
    assert!(capability
        .services
        .iter()
        .any(|path| path.ends_with("demo.target")));
    assert!(capability
        .sysusers
        .iter()
        .any(|path| path.ends_with("demo.conf")));
    assert!(capability
        .tmpfiles
        .iter()
        .any(|path| path.ends_with("demo.conf")));
    assert!(capability
        .udev
        .iter()
        .any(|path| path.ends_with("99-demo.rules")));
    assert!(capability
        .dbus
        .iter()
        .any(|path| path.ends_with("demo.conf")));
    assert!(capability
        .firmware
        .iter()
        .any(|path| path.ends_with("demo.bin")));
    assert!(capability
        .kernel_modules
        .iter()
        .any(|path| path.ends_with("demo.ko")));
    assert!(capability.requires_init);
    assert!(capability.host_integration_required());
}

#[test]
fn ignores_system_capability_directories() {
    let mut directory = entry("/usr/lib/sysusers.d/", 0o755);
    directory.kind = PlanEntryKind::Directory;
    let mut tmpfiles = entry("/usr/lib/tmpfiles.d/", 0o755);
    tmpfiles.kind = PlanEntryKind::Directory;
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![directory, tmpfiles],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let capability = inspect(&plan);
    assert!(capability.sysusers.is_empty());
    assert!(capability.tmpfiles.is_empty());
    assert!(!capability.host_integration_required());
}

#[test]
fn ignores_system_capabilities_from_host_dependency_entries() {
    let mut service = entry("/usr/lib/systemd/system/host-dep.service", 0o644);
    service.origin = PlanEntryOrigin::Host;
    let mut sysusers = entry("/usr/lib/sysusers.d/host-dep.conf", 0o644);
    sysusers.origin = PlanEntryOrigin::Host;
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![service, sysusers],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let capability = inspect(&plan);
    assert!(capability.services.is_empty());
    assert!(capability.sysusers.is_empty());
    assert!(!capability.host_integration_required());
}

#[test]
fn detects_units_by_package_ownership_when_names_differ() {
    let mut unit = entry("/usr/lib/systemd/system/bluetooth.service", 0o644);
    unit.package = Some("bluez".into());
    let mut other = entry("/usr/lib/systemd/system/dbus.service", 0o644);
    other.package = Some("dbus".into());
    let mut sysusers = entry("/usr/lib/sysusers.d/bluez.conf", 0o644);
    sysusers.package = Some("bluez".into());
    let mut other_config = entry("/usr/lib/sysusers.d/other.conf", 0o644);
    other_config.package = Some("dbus".into());
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "bluez".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![unit, other, sysusers, other_config],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let capability = inspect(&plan);
    assert_eq!(
        capability.services,
        vec!["/usr/lib/systemd/system/bluetooth.service".to_string()]
    );
    assert_eq!(
        capability.sysusers,
        vec!["/usr/lib/sysusers.d/bluez.conf".to_string()]
    );
}

#[test]
fn detects_multiple_units_from_the_root_package() {
    let mut first = entry("/usr/lib/systemd/system/app.service", 0o644);
    first.package = Some("app".into());
    let mut second = entry("/usr/lib/systemd/system/app.socket", 0o644);
    second.package = Some("app".into());
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![first, second],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let capability = inspect(&plan);
    assert_eq!(capability.services.len(), 2);
}

#[test]
fn ignores_units_owned_by_dependency_packages() {
    let mut dependency = entry("/usr/lib/systemd/system/helper.service", 0o644);
    dependency.package = Some("helper".into());
    let mut root = entry("/usr/lib/systemd/system/app.service", 0o644);
    root.package = Some("app".into());
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![dependency, root],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    assert_eq!(
        inspect(&plan).services,
        vec!["/usr/lib/systemd/system/app.service".to_string()]
    );
}

#[test]
fn recognizes_games_directory_commands() {
    assert!(is_command_path("/usr/games/cowsay"));
}

#[test]
fn ignores_commands_owned_by_dependency_packages() {
    use crate::store::plan::{
        PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan,
    };
    let mut dependency = PlanEntry {
        source: std::path::PathBuf::new(),
        target: "/usr/bin/perl".into(),
        host_path: None,
        package: Some("perl".into()),
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0o755,
        kind: PlanEntryKind::File {
            sha256: "0".repeat(64),
        },
        origin: PlanEntryOrigin::Package,
    };
    dependency.origin = PlanEntryOrigin::Package;
    let mut own = dependency.clone();
    own.target = "/usr/bin/cowsay".into();
    own.package = Some("cowsay".into());
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "cowsay".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![dependency, own],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: std::collections::BTreeMap::new(),
        hardlinks: std::collections::BTreeMap::new(),
    };
    let capability = inspect(&plan);
    assert_eq!(capability.commands, vec!["/usr/bin/cowsay".to_string()]);
}
