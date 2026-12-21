use super::descendants_running_as;
use std::path::Path;

#[test]
fn only_descendants_of_the_named_root_are_selected() {
    let dir = std::env::temp_dir().join(format!("portalis-proc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let entry = |pid: &str, ppid: &str, uid: &str, state: &str| {
        let path = dir.join(pid);
        std::fs::create_dir_all(&path).expect("proc entry");
        std::fs::write(
            path.join("status"),
            format!(
                "Name:\ttool\nState:\t{state}\nPPid:\t{ppid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
            ),
        )
        .expect("status");
    };
    entry("100", "1", "0", "S");
    entry("200", "100", "65534", "S");
    entry("300", "200", "65534", "S");
    entry("400", "1", "65534", "S");
    entry("500", "100", "65534", "Z");

    let mut named = descendants_running_as(Path::new(&dir), 100, 65534).expect("scan");
    named.sort();
    assert_eq!(named, vec![200, 300], "wrong set: {named:?}");
    let _ = std::fs::remove_dir_all(&dir);
}
