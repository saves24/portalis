use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn write_script(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn write_file(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

#[test]
fn flat_release_maps_commands_and_rewrites_units() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("stage");
    write_script(&root.join("tool"), "#!/bin/sh\nexit 0\n");
    write_script(&root.join("tool-helper"), "#!/bin/sh\nexit 0\n");
    write_file(
        &root.join("deploy/tool.service"),
        "[Unit]\nDescription=Tool\n[Service]\nExecStart=/usr/local/bin/tool serve\n",
    );
    let analysis = analyze_stage(&root, "tool").unwrap();
    assert_eq!(analysis.layout, LayoutKind::Flat);
    assert_eq!(analysis.units.len(), 1);
    assert_eq!(analysis.primary.as_deref(), Some("/usr/bin/tool"));
    assert_eq!(analysis.commands.len(), 2);
    apply_layout(&root, &analysis).unwrap();
    assert!(root.join("usr/bin/tool").is_file());
    assert!(root.join("usr/bin/tool-helper").is_file());
    let unit = fs::read_to_string(root.join("usr/lib/systemd/system/tool.service")).unwrap();
    assert!(unit.contains("ExecStart=/usr/bin/tool serve"), "{unit}");
    assert!(!root.join("tool").exists());
    assert!(!root.join("deploy/tool.service").exists());
}

#[test]
fn rootless_release_maps_bin_and_keeps_config() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("stage");
    write_script(&root.join("bin/tool"), "#!/bin/sh\nexit 0\n");
    write_file(&root.join("etc/tool/tool.conf"), "enabled=false\n");
    write_file(&root.join("share/doc/tool/README"), "readme\n");
    let analysis = analyze_stage(&root, "tool").unwrap();
    assert_eq!(analysis.layout, LayoutKind::Rootless);
    assert!(analysis
        .mappings
        .iter()
        .any(|mapping| mapping.from == "/bin" && mapping.to == "/usr/bin"));
    assert!(analysis
        .config_paths
        .iter()
        .any(|path| path == "/etc/tool/tool.conf"));
    apply_layout(&root, &analysis).unwrap();
    assert!(root.join("usr/bin/tool").is_file());
    assert!(root.join("etc/tool/tool.conf").is_file());
    assert!(root.join("usr/share/doc/tool/README").is_file());
}

#[test]
fn multiple_unreferenced_flat_commands_are_reported_as_ambiguous() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("stage");
    write_script(&root.join("alpha"), "#!/bin/sh\nexit 0\n");
    write_script(&root.join("beta"), "#!/bin/sh\nexit 0\n");
    let analysis = analyze_stage(&root, "bundle").unwrap();
    assert_eq!(analysis.layout, LayoutKind::Flat);
    assert!(analysis.primary.is_none());
    assert!(!analysis.warnings.is_empty());
    assert_eq!(analysis.commands.len(), 2);
}

#[test]
fn rooted_unit_candidate_is_discovered_without_changing_commands() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("stage");
    write_script(&root.join("usr/bin/tool"), "#!/bin/sh\nexit 0\n");
    write_file(
        &root.join("deploy/tool.service"),
        "[Unit]\nDescription=Tool\n[Service]\nExecStart=/usr/bin/tool\n",
    );
    let analysis = analyze_stage(&root, "tool").unwrap();
    assert_eq!(analysis.layout, LayoutKind::Rooted);
    assert_eq!(analysis.primary.as_deref(), Some("/usr/bin/tool"));
    assert_eq!(analysis.units.len(), 1);
    apply_layout(&root, &analysis).unwrap();
    assert!(root.join("usr/lib/systemd/system/tool.service").is_file());
    assert!(root.join("usr/bin/tool").is_file());
}

#[test]
fn service_reference_selects_the_primary_command_without_package_name_match() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("stage");
    write_script(&root.join("alpha"), "#!/bin/sh\nexit 0\n");
    write_script(&root.join("beta"), "#!/bin/sh\nexit 0\n");
    write_file(
        &root.join("deploy/worker.service"),
        "[Unit]\nDescription=Worker\n[Service]\nExecStart=/usr/bin/beta serve\n",
    );
    let analysis = analyze_stage(&root, "bundle").unwrap();
    assert_eq!(analysis.layout, LayoutKind::Flat);
    assert_eq!(analysis.primary.as_deref(), Some("/usr/bin/beta"));
    assert!(analysis
        .commands
        .iter()
        .any(|command| command.name == "beta" && command.service));
}

#[test]
fn flat_relative_symlink_alias_moves_with_its_command() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("stage");
    write_script(&root.join("tool"), "#!/bin/sh\nexit 0\n");
    std::os::unix::fs::symlink("tool", root.join("alias")).unwrap();
    let analysis = analyze_stage(&root, "tool").unwrap();
    assert!(analysis
        .mappings
        .iter()
        .any(|mapping| mapping.from == "/alias" && mapping.to == "/usr/bin/alias"));
    apply_layout(&root, &analysis).unwrap();
    assert!(root.join("usr/bin/alias").is_symlink());
    assert_eq!(
        fs::read_link(root.join("usr/bin/alias")).unwrap(),
        Path::new("tool")
    );
    assert!(root.join("usr/bin/tool").is_file());
}

#[test]
fn flat_absolute_symlink_is_not_mapped_as_a_command() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("stage");
    write_script(&root.join("tool"), "#!/bin/sh\nexit 0\n");
    std::os::unix::fs::symlink("/etc/passwd", root.join("escape")).unwrap();
    let analysis = analyze_stage(&root, "tool").unwrap();
    assert!(!analysis
        .mappings
        .iter()
        .any(|mapping| mapping.from == "/escape"));
}
