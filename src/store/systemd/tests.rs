use super::*;
use crate::store::plan::{PackageMetadata, PlanEntry, PlanEntryKind, PlanEntryOrigin, StorePlan};
use std::collections::BTreeMap;

fn plan_with(entries: Vec<PlanEntry>) -> StorePlan {
    StorePlan {
        metadata: PackageMetadata {
            name: "app".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries,
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: BTreeMap::new(),
        hardlinks: BTreeMap::new(),
    }
}

fn entry(target: &str, host_path: Option<&str>, mode: u32) -> PlanEntry {
    PlanEntry {
        source: std::path::PathBuf::new(),
        target: target.into(),
        host_path: host_path.map(str::to_string),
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
fn exec_start_rewrites_only_service_exec_start_line() {
    let plan = plan_with(vec![entry("/usr/libexec/daemon", None, 0o755)]);
    let text = "[Unit]\nDescription=Demo\n[Service]\nType=notify\nExecStart=/usr/libexec/daemon --serve\nExecStartPre=/bin/true\nExecReload=/bin/kill -HUP $MAINPID\nExecStartPost=/bin/true\nExecStop=/bin/kill -TERM $MAINPID\nExecStopPost=/bin/true\n";
    let analysis = analyze_unit("app", "app.service", text, &plan);
    assert!(!analysis.blocking, "{:?}", analysis.diagnostics);
    assert_eq!(
        analysis.rewritten_exec_starts(),
        vec![(
            "/usr/libexec/daemon".to_string(),
            "/usr/local/lib/portalis/launchers/default/app.service/usr/libexec/daemon".to_string()
        )]
    );
    let rewritten = analysis.rewritten.expect("rewrite");
    assert!(rewritten.contains(
            "ExecStart=/usr/local/lib/portalis/launchers/default/app.service/usr/libexec/daemon --serve"
        ));
    assert!(rewritten.contains("ExecStartPre=/bin/true"));
    assert!(rewritten.contains("ExecReload=/bin/kill -HUP $MAINPID"));
    assert!(rewritten.contains("ExecStartPost=/bin/true"));
    assert!(rewritten.contains("ExecStop=/bin/kill -TERM $MAINPID"));
    assert!(rewritten.contains("ExecStopPost=/bin/true"));
    assert!(!rewritten.contains("ExecStart=/usr/libexec/daemon"));
}

#[test]
fn exact_host_launcher_path_does_not_rewrite_unit() {
    let plan = plan_with(vec![entry("/usr/bin/app", Some("/usr/sbin/app"), 0o755)]);
    let text = "[Service]\nExecStart=/usr/sbin/app --flag\n";
    let analysis = analyze_unit("app", "app.service", text, &plan);
    assert!(!analysis.blocking, "{:?}", analysis.diagnostics);
    assert!(analysis.rewritten.is_none());
    assert_eq!(
        analysis.exec_starts[0].launcher.as_deref(),
        Some("/usr/sbin/app")
    );
    assert!(!analysis.exec_starts[0].rewritten);
}

#[test]
fn exec_start_prefix_and_arguments_are_preserved() {
    let plan = plan_with(vec![entry("/usr/bin/app", Some("/usr/sbin/app"), 0o755)]);
    let text = "[Service]\nExecStart=@-/usr/bin/app argv0 --one \"two three\"\n";
    let analysis = analyze_unit("app", "app.service", text, &plan);
    let rewritten = analysis.rewritten.expect("rewrite");
    assert!(rewritten.contains("ExecStart=@-/usr/sbin/app argv0 --one \"two three\""));
}

#[test]
fn unit_types_and_invalid_multiple_exec_start() {
    let plan = plan_with(vec![entry("/usr/bin/app", Some("/usr/bin/app"), 0o755)]);
    for kind in [
        "simple",
        "exec",
        "forking",
        "notify",
        "notify-reload",
        "oneshot",
        "idle",
        "dbus",
    ] {
        let text = format!("[Service]\nType={kind}\nExecStart=/usr/bin/app\n");
        let analysis = analyze_unit("app", "app.service", &text, &plan);
        assert!(!analysis.blocking, "{kind}: {:?}", analysis.diagnostics);
    }
    let invalid =
        "[Service]\nType=simple\nExecStart=/usr/bin/app\nExecStart=/usr/bin/app --again\n";
    assert!(analyze_unit("app", "app.service", invalid, &plan).blocking);
    let oneshot =
        "[Service]\nType=oneshot\nExecStart=/usr/bin/app\nExecStart=/usr/bin/app --again\n";
    assert!(!analyze_unit("app", "app.service", oneshot, &plan).blocking);
    let unknown = "[Service]\nType=unknown-type\nExecStart=/usr/bin/app\n";
    assert!(!analyze_unit("app", "app.service", unknown, &plan).blocking);
}

#[test]
fn non_root_identity_and_dynamic_user_fail_closed() {
    let plan = plan_with(vec![entry("/usr/bin/app", Some("/usr/bin/app"), 0o755)]);
    for directive in ["User=daemon", "DynamicUser=yes", "UserNS=yes", "User=%i"] {
        let text = format!("[Service]\n{directive}\nExecStart=/usr/bin/app\n");
        let analysis = analyze_unit("app", "app.service", &text, &plan);
        assert!(
            !analysis.blocking,
            "{directive}: {:?}",
            analysis.diagnostics
        );
        assert!(analysis
            .diagnostics
            .iter()
            .any(|diag| diag.cause == "user-identity"));
    }
    let ok = "[Service]\nUser=root\nGroup=root\nSupplementaryGroups=audio video\nUMask=0027\nExecStart=/usr/bin/app\n";
    let analysis = analyze_unit("app", "app.service", ok, &plan);
    assert!(!analysis.blocking, "{:?}", analysis.diagnostics);
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.message.contains("UMask=0027")));
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.message.contains("SupplementaryGroups=audio video")));
}

#[test]
fn sandbox_blockers_and_diagnostics_are_distinct() {
    let plan = plan_with(vec![entry("/usr/bin/app", Some("/usr/bin/app"), 0o755)]);
    let base = "ExecStart=/usr/bin/app\n";
    for directive in ["RootDirectory=/srv/root", "RootImage=/srv/root.img"] {
        let text = format!("[Service]\n{directive}\n{base}");
        let analysis = analyze_unit("app", "app.service", &text, &plan);
        assert!(analysis.blocking, "{directive}: {:?}", analysis.diagnostics);
        assert!(analysis
            .diagnostics
            .iter()
            .any(|diag| diag.cause == "systemd-sandbox"));
    }
    for directive in ["RestrictNamespaces=yes", "SystemCallFilter=~@mount"] {
        let text = format!("[Service]\n{directive}\n{base}");
        let analysis = analyze_unit("app", "app.service", &text, &plan);
        assert!(
            !analysis.blocking,
            "{directive}: {:?}",
            analysis.diagnostics
        );
        assert!(analysis.prepared_view, "{directive}");
        assert!(analysis
            .diagnostics
            .iter()
            .any(|diag| diag.cause == "systemd-sandbox" && diag.warning));
    }
    let bounded = "[Service]\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nExecStart=/usr/bin/app\n";
    let analysis = analyze_unit("app", "app.service", bounded, &plan);
    assert!(!analysis.blocking);
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.warning && diag.message.contains("CapabilityBoundingSet")));
    let allowed = "[Service]\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\nReadOnlyPaths=/etc\nReadWritePaths=/var/lib/app\nNoNewPrivileges=yes\nCapabilityBoundingSet=CAP_SYS_ADMIN CAP_NET_BIND_SERVICE\nRestrictNamespaces=~mnt\nSystemCallFilter=@system-service\nProtectProc=invisible\nExecStart=/usr/bin/app\n";
    let analysis = analyze_unit("app", "app.service", allowed, &plan);
    assert!(!analysis.blocking, "{:?}", analysis.diagnostics);
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.message.contains("NoNewPrivileges=yes")));
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.message.contains("ProtectSystem=strict")));
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.message.contains("SystemCallFilter=@system-service")));
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.message.contains("ProtectProc=invisible")));
}

#[test]
fn lsm_unit_directives_are_diagnosed_without_blocking_integration() {
    let plan = plan_with(vec![entry("/usr/bin/app", Some("/usr/bin/app"), 0o755)]);
    let text = "[Service]\nAppArmorProfile=app-profile\nSELinuxContext=system_u:system_r:app_t:s0\nExecStart=/usr/bin/app\n";
    let analysis = analyze_unit("app", "app.service", text, &plan);
    assert!(!analysis.blocking, "{:?}", analysis.diagnostics);
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.cause == "apparmor"));
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.cause == "selinux"));
}

#[test]
fn unresolved_or_shell_exec_start_is_blocked() {
    let plan = plan_with(vec![entry("/usr/bin/app", Some("/usr/bin/app"), 0o755)]);
    let unknown = "[Service]\nExecStart=/usr/bin/not-packaged\n";
    assert!(analyze_unit("app", "app.service", unknown, &plan).blocking);
    let shell = "[Service]\nExecStart=/bin/sh -c true\n";
    assert!(analyze_unit("app", "app.service", shell, &plan).blocking);
    let template = "[Service]\nType=oneshot\n";
    assert!(!analyze_unit("app", "app.service", template, &plan).blocking);
    let reset = "[Service]\nType=oneshot\nExecStart=/usr/bin/app\nExecStart=\nExecStart=/usr/bin/app --two\n";
    let analysis = analyze_unit("app", "app.service", reset, &plan);
    assert!(!analysis.blocking);
    assert_eq!(analysis.exec_starts.len(), 1);
    assert_eq!(analysis.exec_starts[0].arguments, "--two");
}

#[test]
fn exec_start_parser_handles_continuations_and_quotes() {
    let text = "[Service]\nExecStart=/usr/bin/app \\\n  --serve \\\n  --port 80\nExecStart=\"\n";
    assert_eq!(exec_start_paths(text), vec!["/usr/bin/app".to_string()]);
}

#[test]
fn host_dropin_directories_are_reported_without_modification() {
    let work = tempfile::tempdir().unwrap();
    let paths = crate::paths::Paths::at(work.path());
    paths.ensure_layout().unwrap();
    let dropin = paths.under_path(Path::new("/etc/systemd/system/app.service.d"));
    std::fs::create_dir_all(&dropin).unwrap();
    std::fs::write(dropin.join("override.conf"), "[Service]\nExecStart=\n").unwrap();
    let diagnostics = dropin_diagnostics(&paths, "app", "app.service");
    assert!(diagnostics
        .iter()
        .any(|diag| diag.cause == "systemd-dropin"));
    assert!(dropin.join("override.conf").is_file());
}

#[test]
fn pending_package_owned_units_report_reasons_and_dependency_units_are_excluded() {
    let work = tempfile::tempdir().unwrap();
    let paths = crate::paths::Paths::at(work.path());
    let store_root = work.path().join("store");
    let unit_dir = store_root.join("usr/lib/systemd/system");
    std::fs::create_dir_all(&unit_dir).unwrap();
    std::fs::write(
        unit_dir.join("app.service"),
        "[Service]\nUser=daemon\nExecStart=/usr/bin/app\n",
    )
    .unwrap();
    std::fs::write(
        unit_dir.join("dependency.service"),
        "[Service]\nExecStart=/usr/bin/app\n",
    )
    .unwrap();
    let mut unit_entry = entry("/usr/lib/systemd/system/app.service", None, 0o644);
    unit_entry.package = Some("app".into());
    let mut dependency_entry = entry("/usr/lib/systemd/system/dependency.service", None, 0o644);
    dependency_entry.package = Some("dependency".into());
    let plan = plan_with(vec![
        entry("/usr/bin/app", Some("/usr/bin/app"), 0o755),
        unit_entry,
        dependency_entry,
    ]);
    let manifest = layout::Manifest {
        id: "app-1-test".into(),
        archive_sha256: "a".repeat(64),
        entry: None,
        commands: Vec::new(),
        host_entry: None,
        plan,
        active: false,
        host_integration: Vec::new(),
        runtime_capability: Some(crate::store::detect::RuntimeCapability {
            services: vec![
                "/usr/lib/systemd/system/app.service".into(),
                "/usr/lib/systemd/system/dependency.service".into(),
            ],
            ..Default::default()
        }),
        dependency_layers: Vec::new(),
    };
    let store_entry = layout::StoreEntry {
        id: manifest.id.clone(),
        manifest,
        path: store_root,
        archived: false,
    };
    let diagnostics = manifest_unit_diagnostics(&paths, &store_entry);
    assert!(diagnostics
        .iter()
        .any(|diag| diag.cause == "not-integrated" && diag.unit == "app.service"));
    assert!(diagnostics
        .iter()
        .any(|diag| diag.cause == "user-identity" && diag.unit == "app.service"));
    assert!(!diagnostics
        .iter()
        .any(|diag| diag.unit == "dependency.service"));
}

#[test]
fn environment_files_are_mapped_into_the_store_root() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path();
    std::fs::create_dir_all(root.join("etc/default")).unwrap();
    std::fs::write(root.join("etc/default/app"), b"A=1\n").unwrap();
    std::fs::write(root.join("etc/default/other"), b"B=2\n").unwrap();
    let plan = plan_with(vec![entry("/usr/bin/app", Some("/usr/bin/app"), 0o755)]);
    let text = "[Service]\nEnvironmentFile=/etc/default/app\nEnvironmentFile=-/etc/default/missing /etc/default/other\nExecStart=/usr/bin/app\n";
    let analysis = analyze_unit_for_store("app", "app.service", "id", root, text, &plan);
    assert!(!analysis.blocking, "{:?}", analysis.diagnostics);
    let rewritten = analysis.rewritten.expect("rewrite");
    let first = root.join("etc/default/app");
    let optional = root.join("etc/default/missing");
    let other = root.join("etc/default/other");
    assert!(rewritten.contains(&format!("EnvironmentFile={}", first.display())));
    assert!(rewritten.contains(&format!(
        "EnvironmentFile=-{} {}",
        optional.display(),
        other.display()
    )));
}

#[test]
fn missing_required_environment_file_blocks_integration() {
    let work = tempfile::tempdir().unwrap();
    let plan = plan_with(vec![entry("/usr/bin/app", Some("/usr/bin/app"), 0o755)]);
    let text = "[Service]\nEnvironmentFile=/etc/default/missing\nExecStart=/usr/bin/app\n";
    let analysis = analyze_unit_for_store("app", "app.service", "id", work.path(), text, &plan);
    assert!(analysis.blocking);
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.cause == "environment-file"));
    assert!(analysis.rewritten.is_none());
}

#[test]
fn unsupported_environment_file_syntax_blocks() {
    let work = tempfile::tempdir().unwrap();
    let plan = plan_with(vec![entry("/usr/bin/app", Some("/usr/bin/app"), 0o755)]);
    for value in ["relative", "/etc/default/%i", "-", "/etc/default/a\"b"] {
        let text = format!("[Service]\nEnvironmentFile={value}\nExecStart=/usr/bin/app\n");
        let analysis =
            analyze_unit_for_store("app", "app.service", "id", work.path(), &text, &plan);
        assert!(analysis.blocking, "{value}: {:?}", analysis.diagnostics);
    }
}

#[test]
fn environment_file_symlink_inside_store_is_rejected() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path();
    std::fs::create_dir_all(root.join("etc/default")).unwrap();
    std::fs::write(root.join("etc/default/real"), b"A=1\n").unwrap();
    std::os::unix::fs::symlink("real", root.join("etc/default/link")).unwrap();
    let plan = plan_with(vec![entry("/usr/bin/app", Some("/usr/bin/app"), 0o755)]);
    let text = "[Service]\nEnvironmentFile=/etc/default/link\nExecStart=/usr/bin/app\n";
    let analysis = analyze_unit_for_store("app", "app.service", "id", root, text, &plan);
    assert!(analysis.blocking);
}

#[test]
fn other_command_directives_use_store_launchers() {
    let plan = plan_with(vec![
        entry("/usr/bin/app", Some("/usr/bin/app"), 0o755),
        entry("/usr/libexec/helper", None, 0o755),
    ]);
    let text = "[Service]\nExecStartPre=/usr/libexec/helper --check\nExecStart=/usr/bin/app\nExecStartPost=/usr/libexec/helper --after\nExecReload=/bin/kill -HUP $MAINPID\n";
    let analysis = analyze_unit("app", "app.service", text, &plan);
    assert!(!analysis.blocking, "{:?}", analysis.diagnostics);
    let rewritten = analysis.rewritten.expect("rewrite");
    let launcher = "/usr/local/lib/portalis/launchers/default/app.service/usr/libexec/helper";
    assert!(rewritten.contains(&format!("ExecStartPre={launcher} --check")));
    assert!(rewritten.contains(&format!("ExecStartPost={launcher} --after")));
    assert!(rewritten.contains("ExecReload=/bin/kill -HUP $MAINPID"));
}

#[test]
fn path_directives_that_conflict_with_the_store_view_are_rejected() {
    let plan = plan_with(vec![entry("/usr/bin/app", Some("/usr/bin/app"), 0o755)]);
    for directive in [
        "WorkingDirectory=/var/lib/app",
        "WorkingDirectory=/opt/app",
        "PIDFile=/var/lib/app.pid",
        "StateDirectory=app",
        "CacheDirectory=app",
        "LogsDirectory=app",
        "ConfigurationDirectory=app",
    ] {
        let text = format!("[Service]\n{directive}\nExecStart=/usr/bin/app\n");
        let analysis = analyze_unit("app", "app.service", &text, &plan);
        assert!(
            !analysis.blocking,
            "{directive}: {:?}",
            analysis.diagnostics
        );
        assert!(analysis
            .diagnostics
            .iter()
            .any(|diag| diag.cause == "systemd-path"));
    }
    for directive in [
        "WorkingDirectory=/run/app",
        "PIDFile=/run/app.pid",
        "PIDFile=app.pid",
        "RuntimeDirectory=app",
    ] {
        let text = format!("[Service]\n{directive}\nExecStart=/usr/bin/app\n");
        let analysis = analyze_unit("app", "app.service", &text, &plan);
        assert!(
            !analysis.blocking,
            "{directive}: {:?}",
            analysis.diagnostics
        );
    }
}

#[test]
fn sandbox_rejection_matches_irqbalance_restrictions() {
    let plan = plan_with(vec![entry(
        "/usr/bin/irqbalance",
        Some("/usr/sbin/irqbalance"),
        0o755,
    )]);
    let text = "[Service]\nExecStart=/usr/sbin/irqbalance\nRestrictNamespaces=yes\nSystemCallFilter=@cpu-emulation @privileged @system-service\nSystemCallFilter=~@clock @module @mount @obsolete @raw-io @reboot @resources @swap\n";
    let analysis = analyze_unit("irqbalance", "irqbalance.service", text, &plan);
    assert!(!analysis.blocking, "{:?}", analysis.diagnostics);
    assert!(analysis.prepared_view);
    assert!(
        analysis
            .diagnostics
            .iter()
            .any(|diag| diag.cause == "systemd-sandbox"
                && diag.message.contains("RestrictNamespaces"))
    );
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.cause == "systemd-sandbox" && diag.message.contains("SystemCallFilter")));
    assert!(analysis.rewritten.is_some());
}

#[test]
fn environment_file_unit_prefix_specifier_maps_to_store_configuration() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path();
    std::fs::create_dir_all(root.join("etc/default")).unwrap();
    std::fs::write(root.join("etc/default/networkd-dispatcher"), b"A=1\n").unwrap();
    let plan = plan_with(vec![entry(
        "/usr/bin/networkd-dispatcher",
        Some("/usr/bin/networkd-dispatcher"),
        0o755,
    )]);
    let text =
        "[Service]\nEnvironmentFile=-/etc/default/%p\nExecStart=/usr/bin/networkd-dispatcher\n";
    let analysis = analyze_unit_for_store(
        "networkd-dispatcher",
        "networkd-dispatcher.service",
        "id",
        root,
        text,
        &plan,
    );
    assert!(!analysis.blocking, "{:?}", analysis.diagnostics);
    let rewritten = analysis.rewritten.expect("rewrite");
    assert!(rewritten.contains(&format!(
        "EnvironmentFile=-{}/etc/default/networkd-dispatcher",
        root.display()
    )));
}

#[test]
fn all_system_call_filter_lines_are_detected() {
    let plan = plan_with(vec![entry("/usr/bin/app", Some("/usr/bin/app"), 0o755)]);
    let text = "[Service]\nSystemCallFilter=~@mount\nSystemCallFilter=@system-service\nExecStart=/usr/bin/app\n";
    let analysis = analyze_unit("app", "app.service", text, &plan);
    assert!(!analysis.blocking, "{:?}", analysis.diagnostics);
    assert!(analysis.prepared_view);
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.cause == "systemd-sandbox"
            && diag.message.contains("SystemCallFilter=~@mount")));
    let errno = "[Service]\nSystemCallFilter=~@mount:EPERM\nExecStart=/usr/bin/app\n";
    let analysis = analyze_unit("app", "app.service", errno, &plan);
    assert!(!analysis.blocking, "{:?}", analysis.diagnostics);
    assert!(analysis.prepared_view);
}

#[test]
fn automatic_view_mode_uses_view_requirement_and_effective_restrictions() {
    let plan = plan_with(vec![entry("/usr/bin/app", Some("/usr/bin/app"), 0o755)]);
    let normal = "[Service]\nExecStart=/usr/bin/app\n";
    let analysis = analyze_unit("app", "app.service", normal, &plan);
    assert!(!analysis.prepared_view);
    assert!(analysis.diagnostics.iter().any(
        |diag| diag.cause == "view-mode" && diag.message.contains("inline Store view selected")
    ));

    let restricted = "[Service]\nExecStart=/usr/bin/app\nRestrictNamespaces=yes\n";
    let analysis = analyze_unit("app", "app.service", restricted, &plan);
    assert!(analysis.prepared_view);
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.cause == "view-mode"
            && diag.message.contains("prepared shared Store view selected")
            && diag.message.contains("RestrictNamespaces=yes")));

    let mount_allowed = "[Service]\nExecStart=/usr/bin/app\nRestrictNamespaces=~mnt\n";
    let analysis = analyze_unit("app", "app.service", mount_allowed, &plan);
    assert!(!analysis.prepared_view);
    assert!(analysis.diagnostics.iter().any(
        |diag| diag.cause == "view-mode" && diag.message.contains("inline Store view selected")
    ));

    let syscall_mount = "[Service]\nExecStart=/usr/bin/app\nSystemCallFilter=~@mount\n";
    let analysis = analyze_unit("app", "app.service", syscall_mount, &plan);
    assert!(analysis.prepared_view);

    let syscall_unrelated = "[Service]\nExecStart=/usr/bin/app\nSystemCallFilter=~@network-io\n";
    let analysis = analyze_unit("app", "app.service", syscall_unrelated, &plan);
    assert!(!analysis.prepared_view);

    let no_exec = "[Service]\nType=oneshot\nRestrictNamespaces=yes\n";
    let analysis = analyze_unit("app", "app.service", no_exec, &plan);
    assert!(!analysis.prepared_view);
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.cause == "view-mode" && diag.message.contains("does not resolve")));

    let host_only_plan = plan_with(vec![entry("/home/user/app", Some("/home/user/app"), 0o755)]);
    let no_view = "[Service]\nExecStart=/home/user/app\nRestrictNamespaces=yes\n";
    let analysis = analyze_unit("app", "app.service", no_view, &host_only_plan);
    assert!(!analysis.prepared_view);
    assert!(analysis
        .diagnostics
        .iter()
        .any(|diag| diag.cause == "view-mode"
            && diag.message.contains("no filesystem view requirement")));
}

#[test]
fn service_exec_from_dependency_package_resolves_to_dependency_entry() {
    let mut helper = entry("/etc/init.d/tinyproxy", None, 0o755);
    helper.package = Some("tinyproxy".into());
    let mut daemon = entry("/usr/bin/tinyproxy", Some("/usr/bin/tinyproxy"), 0o755);
    daemon.package = Some("tinyproxy-bin".into());
    let plan = StorePlan {
        metadata: PackageMetadata {
            name: "tinyproxy".into(),
            version: "1".into(),
            depends: Vec::new(),
        },
        packages: Vec::new(),
        entries: vec![helper, daemon],
        missing: Vec::new(),
        package_lifecycle: Vec::new(),
        owners: BTreeMap::new(),
        hardlinks: BTreeMap::new(),
    };
    let text = "[Unit]\nDescription=Tinyproxy\n[Service]\nExecStart=/usr/bin/tinyproxy -d $FLAGS\n";
    let analysis = analyze_unit("tinyproxy", "tinyproxy.service", text, &plan);
    assert!(!analysis.blocking, "{:?}", analysis.diagnostics);
    let rewritten = analysis.rewritten.expect("rewrite");
    assert!(
        rewritten.contains(
            "ExecStart=/usr/local/lib/portalis/launchers/default/tinyproxy.service/usr/bin/tinyproxy -d $FLAGS"
        ),
        "{rewritten}"
    );
}
