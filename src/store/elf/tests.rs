use super::*;
use crate::store::plan::PlanEntryOrigin;

fn file(target: &str, source: PathBuf) -> PlanEntry {
    PlanEntry {
        source,
        target: target.to_string(),
        host_path: None,
        package: None,
        original_mode: None,
        original_capability: None,
        identity: None,
        mode: 0,
        kind: PlanEntryKind::File {
            sha256: "00".into(),
        },
        origin: PlanEntryOrigin::Host,
    }
}

#[test]
fn closes_over_the_running_binary() {
    // Static musl test executables have no NEEDED entries; use a real
    // dynamically linked ELF so the closure logic is still exercised.
    let exe = crate::elf::dynamic_elf_for_tests();
    let info = crate::elf::elf_info(&exe).unwrap();
    let mut entries = vec![file(&exe.to_string_lossy(), exe.clone())];
    for needed in &info.needed {
        let name = basename(needed).unwrap();
        entries.push(file(
            &format!("/usr/lib/{name}"),
            PathBuf::from("/nonexistent"),
        ));
    }
    if let Some(interpreter) = &info.interpreter {
        let name = basename(interpreter).unwrap();
        entries.push(file(&format!("/lib/{name}"), PathBuf::from("/nonexistent")));
    }
    let closure = close(entries, &[exe]).unwrap();
    assert!(closure.missing.is_empty(), "{:?}", closure.missing);
    assert!(closure.entries.len() > 1);
}

#[test]
fn reports_a_library_without_a_provider() {
    let exe = crate::elf::dynamic_elf_for_tests();
    let info = crate::elf::elf_info(&exe).unwrap();
    assert!(!info.needed.is_empty());
    let closure = close(vec![file(&exe.to_string_lossy(), exe.clone())], &[exe]).unwrap();
    assert!(!closure.missing.is_empty());
}

fn symlink(target: &str, link_target: &str) -> PlanEntry {
    PlanEntry {
        kind: PlanEntryKind::Symlink {
            target: link_target.to_string(),
        },
        ..file(target, PathBuf::from("/nonexistent"))
    }
}

#[test]
fn closes_symlink_aliases_in_original_order() {
    let entries = vec![
        file("/usr/lib/real-file", PathBuf::from("/nonexistent")),
        symlink("/usr/lib/libdemo.so", "/usr/lib/real-file"),
        symlink("/usr/lib/link-to-link", "/usr/lib/libdemo.so"),
        file("/usr/lib/unrelated", PathBuf::from("/nonexistent")),
    ];
    let root = PathBuf::from("/usr/lib/link-to-link");
    let closure = close(entries, std::slice::from_ref(&root)).unwrap();
    let targets: Vec<&str> = closure.entries.iter().map(|e| e.target.as_str()).collect();
    assert_eq!(
        targets,
        vec![
            "/usr/lib/libdemo.so",
            "/usr/lib/link-to-link",
            "/usr/lib/real-file"
        ]
    );
    assert!(closure.missing.is_empty());
}

#[test]
#[ignore = "benchmark"]
fn closure_benchmark_indexed_vs_linear_scan() {
    use std::time::Instant;
    let mut entries = Vec::new();
    for index in 0..4000 {
        entries.push(file(
            &format!("/usr/lib/data-{index}.bin"),
            PathBuf::from("/nonexistent"),
        ));
    }
    for index in 0..300 {
        entries.push(symlink(
            &format!("/usr/lib/lib{index}.so"),
            &format!("/usr/lib/lib{}.so", index + 1),
        ));
    }
    let root = PathBuf::from("/usr/lib/lib0.so");
    let naive = |entries: &[PlanEntry]| -> usize {
        let start = entries
            .iter()
            .position(|entry| entry.target == "/usr/lib/lib0.so")
            .unwrap();
        let mut queue = std::collections::VecDeque::from([start]);
        let mut kept = std::collections::BTreeSet::new();
        while let Some(index) = queue.pop_front() {
            let entry = &entries[index];
            if !kept.insert(entry.target.clone()) {
                continue;
            }
            if let PlanEntryKind::Symlink { target } = &entry.kind {
                for (pos, alias) in entries.iter().enumerate() {
                    if basename(&alias.target) == basename(target) {
                        queue.push_back(pos);
                    }
                }
            }
        }
        kept.len()
    };
    let started = Instant::now();
    let expected = naive(&entries);
    let naive_time = started.elapsed();
    let started = Instant::now();
    let closure = close(entries.clone(), std::slice::from_ref(&root)).unwrap();
    let indexed_time = started.elapsed();
    assert_eq!(expected, closure.entries.len());
    println!("naive={naive_time:?} indexed={indexed_time:?}");
}
