use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

fn temp_root(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "portalis-pstratum-plan-{}-{name}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn set_security_capability(path: &Path) -> bool {
    let mut value = [0u8; 20];
    value[..4].copy_from_slice(&0x0200_0001u32.to_le_bytes());
    let name = std::ffi::CString::new("security.capability").unwrap();
    let path_c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    unsafe {
        libc::setxattr(
            path_c.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        ) == 0
    }
}

fn inspect_path(path: &Path) -> Result<ExecutableFormat> {
    let mut file = fs::File::open(path)?;
    inspect_executable_format(path, &mut file, None)
}

fn dynamic_host_fixture(root: &Path) -> Option<(PathBuf, String, PathBuf)> {
    let exe = std::env::current_exe().ok()?;
    let exe_format = inspect_path(&exe).ok()?;
    let ExecutableFormat::DynamicElf { interpreter } = exe_format else {
        return None;
    };
    let host_loader = Path::new(&interpreter).to_path_buf();
    if !host_loader.is_file() {
        return None;
    }
    let target = root.join("app");
    fs::copy(&exe, &target).ok()?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).ok()?;
    let loader = root.join(interpreter.trim_start_matches('/'));
    if let Some(parent) = loader.parent() {
        fs::create_dir_all(parent).ok()?;
    }
    fs::copy(&host_loader, &loader).ok()?;
    fs::set_permissions(&loader, fs::Permissions::from_mode(0o755)).ok()?;
    Some((target, interpreter, loader))
}

#[test]
fn classifies_invalid_elf_shebang_and_plain_file() {
    let root = temp_root("formats");
    let invalid = root.join("invalid-elf");
    fs::write(&invalid, b"\x7fELFnot-an-elf").unwrap();
    let error = inspect_path(&invalid).unwrap_err().to_string();
    assert!(error.contains("invalid ELF"), "{error}");

    let script = root.join("script");
    fs::write(&script, b"#!/usr/bin/env python3\n").unwrap();
    assert_eq!(
        inspect_path(&script).unwrap(),
        ExecutableFormat::Script {
            interpreter: "/usr/bin/env".into(),
            argument: Some("python3".into())
        }
    );

    let plain = root.join("plain");
    fs::write(&plain, b"not an executable format").unwrap();
    assert_eq!(inspect_path(&plain).unwrap(), ExecutableFormat::NotElf);

    if let Ok(dir_file) = fs::File::open(&root) {
        let error = inspect_executable_format(&root, &mut dir_file.try_clone().unwrap(), None)
            .expect_err("directory read should fail");
        assert!(error.to_string().contains("reading executable"), "{error}");
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn classifies_dynamic_and_static_elf() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Ok(format) = inspect_path(&exe) else {
        return;
    };
    let ExecutableFormat::DynamicElf { interpreter } = format else {
        return;
    };
    let loader = Path::new(&interpreter);
    if loader.is_file() {
        assert_eq!(inspect_path(loader).unwrap(), ExecutableFormat::StaticElf);
    }
}

#[test]
fn rejects_missing_escaping_nonregular_and_internal_loader_paths() {
    let root = temp_root("loader-resolution");
    assert!(format!(
        "{:#}",
        resolve_interpreter_in_root(&root, "/lib/ld.so", "dynamic ELF interpreter").unwrap_err()
    )
    .to_ascii_lowercase()
    .contains("missing"));

    fs::create_dir_all(root.join("lib")).unwrap();
    symlink("../../../../etc/passwd", root.join("lib/ld.so")).unwrap();
    assert!(format!(
        "{:#}",
        resolve_interpreter_in_root(&root, "/lib/ld.so", "dynamic ELF interpreter").unwrap_err()
    )
    .contains("escapes"));

    fs::create_dir_all(root.join("usr/bin")).unwrap();
    fs::write(root.join("usr/bin/app"), b"app").unwrap();
    symlink("/usr/bin/app", root.join("lib/internal")).unwrap();
    assert_eq!(
        resolve_interpreter_in_root(&root, "/lib/internal", "dynamic ELF interpreter").unwrap(),
        root.join("usr/bin/app")
    );

    fs::create_dir_all(root.join("usr/bin/dir")).unwrap();
    assert!(format!(
        "{:#}",
        resolve_interpreter_in_root(&root, "/usr/bin/dir", "dynamic ELF interpreter").unwrap_err()
    )
    .contains("not a regular file"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn resolves_usrmerge_interpreter_alias_for_legacy_stores() {
    let root = temp_root("usrmerge-interpreter");
    fs::create_dir_all(root.join("usr/lib64")).unwrap();
    fs::write(root.join("usr/lib64/ld-linux-x86-64.so.2"), b"loader").unwrap();
    assert_eq!(
        resolve_interpreter_in_root(&root, "/lib64/ld-linux-x86-64.so.2", "loader").unwrap(),
        root.join("usr/lib64/ld-linux-x86-64.so.2")
    );
    fs::create_dir_all(root.join("usr/bin")).unwrap();
    fs::write(root.join("usr/bin/sh"), b"shell").unwrap();
    assert_eq!(
        resolve_interpreter_in_root(&root, "/bin/sh", "shell").unwrap(),
        root.join("usr/bin/sh")
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn interpreter_fallback_preserves_original_priority_and_rejects_escapes() {
    let root = temp_root("interpreter-priority");
    fs::create_dir_all(root.join("lib64")).unwrap();
    fs::create_dir_all(root.join("usr/lib64")).unwrap();
    fs::write(root.join("lib64/ld.so"), b"original").unwrap();
    fs::write(root.join("usr/lib64/ld.so"), b"fallback").unwrap();
    assert_eq!(
        resolve_interpreter_in_root(&root, "/lib64/ld.so", "loader").unwrap(),
        root.join("lib64/ld.so")
    );

    fs::create_dir_all(root.join("usr/etc")).unwrap();
    fs::write(root.join("usr/etc/foo"), b"unrelated").unwrap();
    assert!(
        resolve_interpreter_in_root(&root, "/lib/../etc/foo", "loader").is_err(),
        "alias fallback must not rewrite parent components"
    );

    let escaping = temp_root("interpreter-escape");
    fs::create_dir_all(escaping.join("usr/lib")).unwrap();
    symlink("../../../../etc/passwd", escaping.join("usr/lib/ld.so")).unwrap();
    symlink("usr/lib", escaping.join("lib")).unwrap();
    let error = format!(
        "{:#}",
        resolve_interpreter_in_root(&escaping, "/lib/ld.so", "loader").unwrap_err()
    );
    assert!(error.contains("escapes"), "{error}");

    let weird = temp_root("interpreter-weird");
    fs::create_dir_all(weird.join("usr/lib")).unwrap();
    symlink("../../../../etc/passwd", weird.join("usr/lib/ld.so")).unwrap();
    assert!(resolve_interpreter_in_root(&weird, "/lib/ld.so", "loader").is_err());

    let new_store = temp_root("interpreter-new");
    fs::create_dir_all(new_store.join("usr/lib64")).unwrap();
    fs::write(new_store.join("usr/lib64/ld.so"), b"loader").unwrap();
    symlink("usr/lib64", new_store.join("lib64")).unwrap();
    assert_eq!(
        resolve_interpreter_in_root(&new_store, "/lib64/ld.so", "loader").unwrap(),
        new_store.join("usr/lib64/ld.so")
    );
    assert_eq!(
        usrmerge_interpreter_alias("/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1"),
        Some("/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1".to_string())
    );
    assert_eq!(usrmerge_interpreter_alias("/lib/../etc/foo"), None);
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&escaping);
    let _ = fs::remove_dir_all(&weird);
    let _ = fs::remove_dir_all(&new_store);
}

#[test]
fn rejects_non_elf_loader_and_wrong_architecture_elf() {
    let root = temp_root("loader-format");
    let Some((target, _interpreter, loader)) = dynamic_host_fixture(&root) else {
        let _ = fs::remove_dir_all(&root);
        return;
    };
    let original_target = fs::read(&target).unwrap();
    fs::write(&target, &original_target).unwrap();
    fs::write(&loader, b"not an ELF file").unwrap();
    fs::set_permissions(&loader, fs::Permissions::from_mode(0o755)).unwrap();
    let error = format!("{:#}", validate_execution_plan(&root, &target).unwrap_err());
    assert!(error.contains("not an ELF file"), "{error}");

    let Some((target2, _interpreter2, _loader2)) = dynamic_host_fixture(&root) else {
        let _ = fs::remove_dir_all(&root);
        return;
    };
    let mut elf = fs::read(&target2).unwrap();
    let other = if std::env::consts::ARCH == "x86_64" {
        goblin::elf::header::EM_AARCH64
    } else {
        goblin::elf::header::EM_X86_64
    };
    let endian = elf[5];
    let encoded = if endian == 1 {
        other.to_le_bytes()
    } else {
        other.to_be_bytes()
    };
    elf[18..20].copy_from_slice(&encoded);
    fs::write(&target2, elf).unwrap();
    fs::set_permissions(&target2, fs::Permissions::from_mode(0o755)).unwrap();
    let error = format!("{:#}", inspect_path(&target2).unwrap_err());
    assert!(error.contains("architecture"), "{error}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn validates_dynamic_plan_and_rejects_loader_capability_or_loss() {
    let root = temp_root("dynamic-plan");
    let Some((target, _interpreter, loader)) = dynamic_host_fixture(&root) else {
        let _ = fs::remove_dir_all(&root);
        return;
    };
    assert!(validate_execution_plan(&root, &target).is_ok());
    if set_security_capability(&loader) {
        let error = format!("{:#}", validate_execution_plan(&root, &target).unwrap_err());
        assert!(error.contains("security.capability"), "{error}");
    }
    let _ = fs::remove_file(&loader);
    let error = format!("{:#}", validate_execution_plan(&root, &target).unwrap_err());
    assert!(error.to_ascii_lowercase().contains("missing"), "{error}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rejects_script_missing_interpreter_and_accepts_static_interpreter() {
    let root = temp_root("script-plan");
    let script = root.join("app");
    let missing_interp = root.join("missing-interp");
    fs::write(&script, format!("#!{}\n", missing_interp.display())).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let error = format!("{:#}", validate_execution_plan(&root, &script).unwrap_err());
    assert!(error.to_ascii_lowercase().contains("missing"), "{error}");

    let Some((_target, _interpreter, loader)) = dynamic_host_fixture(&root) else {
        let _ = fs::remove_dir_all(&root);
        return;
    };
    let interp = root.join("static-interp");
    fs::copy(&loader, &interp).unwrap();
    fs::set_permissions(&interp, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(&script, format!("#!{}\n", interp.display())).unwrap();
    assert!(validate_execution_plan(&root, &script).is_ok());
    let _ = fs::remove_dir_all(&root);
}

fn copy_static_loader(dest: &Path) -> bool {
    let Some((target, _interpreter, loader)) = dynamic_host_fixture(dest.parent().unwrap()) else {
        return false;
    };
    let _ = target;
    fs::copy(&loader, dest).is_ok()
        && fs::set_permissions(dest, fs::Permissions::from_mode(0o755)).is_ok()
}

#[test]
fn env_uses_inherited_path_order_and_fails_closed_on_capability() {
    let root = temp_root("env-path");
    let first = root.join("first");
    let second = root.join("second");
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();
    let p1 = first.join("python3");
    let p2 = second.join("python3");
    if !copy_static_loader(&p1) || !copy_static_loader(&p2) {
        let _ = fs::remove_dir_all(&root);
        return;
    }
    let path = std::ffi::OsString::from(format!("{}:{}", first.display(), second.display()));
    let mut files = Vec::new();
    validate_env_program("python3", 1, &mut files, &Some(path.clone())).unwrap();

    if set_security_capability(&p1) {
        let error = format!(
            "{:#}",
            validate_env_program("python3", 1, &mut files, &Some(path.clone())).unwrap_err()
        );
        assert!(error.contains("security.capability"), "{error}");
    }

    fs::remove_file(&p1).unwrap();
    let missing_dir = root.join("missing-dir");
    let path_with_missing =
        std::ffi::OsString::from(format!("{}:{}", missing_dir.display(), second.display()));
    validate_env_program("python3", 1, &mut files, &Some(path_with_missing)).unwrap();
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn env_path_parse_preserves_relative_and_empty_entries() {
    let entries = env_path_entries(&Some(std::ffi::OsString::from(":/rel::"))).unwrap();
    assert_eq!(
        entries,
        vec![
            std::ffi::OsString::from(""),
            std::ffi::OsString::from("/rel"),
            std::ffi::OsString::from(""),
            std::ffi::OsString::from(""),
        ]
    );
}

#[test]
fn env_shebang_is_validated_and_options_fail_closed() {
    if !Path::new("/usr/bin/env").is_file() {
        return;
    }
    let root = temp_root("env-shebang");
    let bindir = root.join("bin");
    fs::create_dir_all(&bindir).unwrap();
    let prog = bindir.join("python3");
    if !copy_static_loader(&prog) {
        let _ = fs::remove_dir_all(&root);
        return;
    }
    let path = std::ffi::OsString::from(bindir.to_string_lossy().into_owned());
    let mut files = Vec::new();
    validate_view_script_chain("/usr/bin/env", Some("python3"), 1, &mut files, &Some(path))
        .unwrap();
    let error = format!(
        "{:#}",
        validate_view_script_chain("/usr/bin/env", Some("-S python3"), 1, &mut files, &None,)
            .unwrap_err()
    );
    assert!(error.contains("options"), "{error}");
    let _ = fs::remove_dir_all(&root);
}
