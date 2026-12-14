use super::*;
use std::os::unix::fs::PermissionsExt;

fn host_program() -> PathBuf {
    for candidate in ["/bin/true", "/usr/bin/true"] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return path;
        }
    }
    panic!("tests need /bin/true");
}

fn place_program(sandbox: &Sandbox, name: &str) -> PathBuf {
    let directory = sandbox.root.join("fixtures");
    fs::create_dir_all(&directory).expect("fixture directory");
    let path = directory.join(name);
    fs::copy(host_program(), &path).expect("copy the host program");
    path
}

fn patch_elf_u16(path: &Path, offset: usize, value: u16) {
    let mut bytes = fs::read(path).expect("read the fixture");
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    fs::write(path, bytes).expect("write the fixture");
}

fn bare_program_name() -> String {
    format!("tool-linux-{}", std::env::consts::ARCH)
}

fn stores(sandbox: &Sandbox) -> Vec<PathBuf> {
    let directory = sandbox.root.join("portalis/store");
    let mut out: Vec<PathBuf> = fs::read_dir(directory)
        .expect("store directory")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    out.sort();
    out
}

fn only_store(sandbox: &Sandbox) -> PathBuf {
    let found = stores(sandbox);
    assert_eq!(found.len(), 1, "expected one store, found {found:?}");
    found.into_iter().next().unwrap()
}

fn assert_no_live_program(sandbox: &Sandbox, name: &str) {
    let live = sandbox.root.join(name);
    assert!(
        fs::symlink_metadata(&live).is_err(),
        "a live entry was created at {}",
        live.display()
    );
}

#[test]
fn bare_elf_installs_only_in_its_store() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let name = bare_program_name();
    let binary = place_program(&sb, &name);

    sb.ok(&["install", binary.to_str().unwrap(), "--version", "1.0"]);

    assert_no_live_program(&sb, &name);
    let store = only_store(&sb);
    let stored = store.join(&name);
    assert!(stored.is_file(), "the program is not in the store");
    assert!(
        !fs::symlink_metadata(&stored)
            .expect("store file")
            .file_type()
            .is_symlink(),
        "the store file is a link"
    );
    assert_eq!(
        fs::metadata(&stored)
            .expect("store file")
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "the store file is not executable"
    );
    assert_eq!(
        fs::read(&stored).expect("store bytes"),
        fs::read(host_program()).expect("host bytes"),
        "the store file differs from the input"
    );
    assert!(sb.ok(&["--verify"]).contains("clean"));
    assert!(sb.ok(&["--show", "tool"]).contains("version    1.0"));

    sb.ok(&["remove", "tool", "--purge", "--force"]);
    assert!(stores(&sb).is_empty(), "remove left the store behind");
    assert_no_live_program(&sb, &name);
}

#[test]
fn bare_elf_without_a_version_uses_zero() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let name = bare_program_name();
    let binary = place_program(&sb, &name);

    let out = sb.run(&["install", binary.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "install failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unknown"),
        "the unknown version was not reported: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(sb.ok(&["--show", "tool"]).contains("version    0"));
    assert_no_live_program(&sb, &name);
}

#[test]
fn foreign_arch_elf_is_refused() {
    if !require_root() {
        return;
    }
    let sb = Sandbox::new();
    let name = bare_program_name();
    let binary = place_program(&sb, &name);
    // e_machine is the third 16-bit field of the ELF header.
    let foreign = if std::env::consts::ARCH == "aarch64" {
        62 // EM_X86_64
    } else {
        183 // EM_AARCH64
    };
    patch_elf_u16(&binary, 18, foreign);

    let out = sb.run(&["install", binary.to_str().unwrap(), "--version", "1.0"]);
    assert!(!out.status.success(), "a foreign ELF was installed");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("targets ELF machine"),
        "the refusal does not name the architecture: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stores(&sb).is_empty(), "a rejected ELF left a store");
}

#[test]
fn relocatable_elf_is_refused() {
    if !require_root() {
        return;
    }
    let sb = Sandbox::new();
    let name = bare_program_name();
    let binary = place_program(&sb, &name);
    // e_type at offset 16: ET_REL is 1.
    patch_elf_u16(&binary, 16, 1);

    let out = sb.run(&["install", binary.to_str().unwrap(), "--version", "1.0"]);
    assert!(!out.status.success(), "a relocatable object was installed");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("relocatable object"),
        "the refusal does not name the file type: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stores(&sb).is_empty(), "a rejected ELF left a store");
}

#[test]
fn bare_elf_upgrade_keeps_the_old_store_for_rollback() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let name = bare_program_name();
    let binary = place_program(&sb, &name);
    sb.ok(&["install", binary.to_str().unwrap(), "--version", "1.0"]);
    let first = only_store(&sb);

    let replacement = PathBuf::from("/bin/false");
    if !replacement.is_file() {
        allow_skip("the upgrade check needs /bin/false");
        return;
    }
    fs::copy(replacement, &binary).expect("replace the program");
    sb.ok(&["upgrade", binary.to_str().unwrap(), "--version", "2.0"]);

    assert_no_live_program(&sb, &name);
    let after = stores(&sb);
    assert_eq!(after.len(), 2, "the old store was not kept: {after:?}");
    assert!(first.is_dir(), "the first store disappeared");
    assert!(sb.ok(&["--show", "tool"]).contains("version    2.0"));
    assert!(sb.ok(&["--verify"]).contains("clean"));

    sb.ok(&["rollback", "tool", "1.0"]);
    assert!(sb.ok(&["--show", "tool"]).contains("version    1.0"));
    assert!(first.join(&name).is_file(), "the old store file is gone");
    assert_no_live_program(&sb, &name);
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn a_failed_upgrade_leaves_the_old_version_alone() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let name = bare_program_name();
    let binary = place_program(&sb, &name);
    sb.ok(&["install", binary.to_str().unwrap(), "--version", "1.0"]);
    let store = only_store(&sb);

    let foreign = if std::env::consts::ARCH == "aarch64" {
        62
    } else {
        183
    };
    patch_elf_u16(&binary, 18, foreign);
    let out = sb.run(&["upgrade", binary.to_str().unwrap(), "--version", "2.0"]);
    assert!(!out.status.success(), "a foreign upgrade was accepted");
    assert!(
        sb.ok(&["--show", "tool"]).contains("version    1.0"),
        "the failed upgrade changed the installed version"
    );
    assert!(store.join(&name).is_file(), "the old store file is gone");
    assert_no_live_program(&sb, &name);
    assert!(sb.ok(&["--verify"]).contains("clean"));
}

#[test]
fn name_flag_on_an_archive_is_refused() {
    if !require_root() {
        return;
    }
    let sb = Sandbox::new();
    let source = sb.root.join("fixtures/archive");
    fs::create_dir_all(source.join("usr/bin")).expect("archive source");
    fs::write(source.join("usr/bin/x"), b"#!/bin/sh\n").expect("payload");
    let archive = sb.root.join("fixtures/x-1.0.tar");
    assert!(
        Command::new("tar")
            .arg("-cf")
            .arg(&archive)
            .arg("-C")
            .arg(&source)
            .arg("usr")
            .status()
            .expect("tar")
            .success(),
        "tar failed"
    );

    let out = sb.run(&["install", archive.to_str().unwrap(), "--name", "renamed"]);
    assert!(!out.status.success(), "an archive accepted --name");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("apply only to a bare ELF"),
        "the refusal does not explain the flag: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn verify_reports_a_changed_bare_elf() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let name = bare_program_name();
    let binary = place_program(&sb, &name);
    sb.ok(&["install", binary.to_str().unwrap(), "--version", "1.0"]);

    let stored = only_store(&sb).join(&name);
    fs::write(&stored, b"changed after install").expect("change the store file");

    let out = sb.run(&["--verify"]);
    assert!(!out.status.success(), "verify accepted a changed program");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("CHANGED"),
        "verify did not report the changed file: {}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn text_file_without_a_suffix_is_not_imported() {
    if !require_root() {
        return;
    }
    let sb = Sandbox::new();
    let path = sb.root.join("fixtures/notes-linux-x86_64");
    fs::create_dir_all(path.parent().unwrap()).expect("fixtures");
    fs::write(&path, b"not a program\n").expect("fixture");

    let out = sb.run(&["install", path.to_str().unwrap()]);
    assert!(!out.status.success(), "a text file was imported");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not something this can import"),
        "the refusal does not explain the input: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn an_archive_cannot_ship_the_store_only_marker() {
    if !require_root() {
        return;
    }
    let sb = Sandbox::new();
    let source = sb.root.join("fixtures/marker");
    fs::create_dir_all(source.join("usr/bin")).expect("archive source");
    fs::write(source.join("usr/bin/x"), b"payload\n").expect("payload");
    fs::write(source.join(".portalis-store-only"), b"bare elf\n").expect("marker");
    let archive = sb.root.join("fixtures/marker-1.0.tar");
    assert!(
        Command::new("tar")
            .arg("-cf")
            .arg(&archive)
            .arg("-C")
            .arg(&source)
            .arg(".")
            .status()
            .expect("tar")
            .success(),
        "tar failed"
    );

    let out = sb.run(&["install", archive.to_str().unwrap()]);
    assert!(
        !out.status.success(),
        "an archive shipped the reserved marker"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("may not ship"),
        "the refusal does not name the reserved marker: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn dry_run_does_not_delete_a_store() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let name = bare_program_name();
    let binary = place_program(&sb, &name);
    sb.ok(&["install", binary.to_str().unwrap(), "--version", "1.0"]);

    let junk = sb.root.join("portalis/store/junk-store");
    fs::create_dir_all(&junk).expect("junk store");
    fs::write(junk.join("file"), b"data\n").expect("junk file");
    let out = sb.run_env(&["clean", "--store", "--yes"], &[("PORTALIS_DRY_RUN", "1")]);
    assert!(
        !out.status.success(),
        "dry-run accepted a destructive clean"
    );
    assert!(junk.is_dir(), "dry-run deleted a store directory");
}

#[test]
fn doctor_accepts_a_store_only_package() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let name = bare_program_name();
    let binary = place_program(&sb, &name);
    sb.ok(&["install", binary.to_str().unwrap(), "--version", "1.0"]);

    let out = sb.run(&["doctor"]);
    assert!(
        out.status.success(),
        "doctor rejected a store-only package\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("Result:"));
}

#[test]
fn bare_elf_name_flag_sets_the_package_name() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let name = bare_program_name();
    let binary = place_program(&sb, &name);
    sb.ok(&[
        "install",
        binary.to_str().unwrap(),
        "--name",
        "renamed",
        "--version",
        "1.0",
    ]);
    assert!(sb.ok(&["--show", "renamed"]).contains("version    1.0"));
    assert!(!sb.run(&["--show", "tool"]).status.success());
}

#[test]
fn bare_elf_version_comes_from_the_file_name() {
    if !require_root() {
        return;
    }
    let _slot = take_build_slot();
    let sb = Sandbox::new();
    let name = format!("thing-1.2.3-linux-{}", std::env::consts::ARCH);
    let binary = place_program(&sb, &name);
    sb.ok(&["install", binary.to_str().unwrap()]);
    assert!(sb.ok(&["--show", "thing"]).contains("version    1.2.3"));
}

#[test]
fn multiple_targets_reject_a_name_override() {
    if !require_root() {
        return;
    }
    let sb = Sandbox::new();
    let first = place_program(&sb, &format!("first-linux-{}", std::env::consts::ARCH));
    let second = place_program(&sb, &format!("second-linux-{}", std::env::consts::ARCH));
    let out = sb.run(&[
        "install",
        first.to_str().unwrap(),
        second.to_str().unwrap(),
        "--name",
        "renamed",
    ]);
    assert!(!out.status.success(), "multiple targets accepted --name");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("single bare ELF"),
        "the refusal does not explain the limit: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn a_bare_elf_cannot_be_installed_into_a_container() {
    if !require_root() {
        return;
    }
    let sb = Sandbox::new();
    let name = bare_program_name();
    let binary = place_program(&sb, &name);
    let out = sb.run(&["install", "--container", binary.to_str().unwrap()]);
    assert!(!out.status.success(), "a bare ELF entered container mode");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot be installed into a container"),
        "the refusal does not explain the mode: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
