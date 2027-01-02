use std::collections::BTreeSet;

/// Top-level names a package payload may use when it is rooted at `/`.
const ROOT_ENTRIES: [&str; 23] = [
    "bin", "boot", "dev", "etc", "home", "include", "lib", "lib32", "lib64", "libexec", "media",
    "mnt", "opt", "proc", "root", "run", "sbin", "share", "srv", "sys", "tmp", "usr", "var",
];

fn path_parts(path: &str) -> Vec<&str> {
    path.trim_start_matches("./")
        .trim_start_matches('/')
        .split('/')
        .filter(|part| !part.is_empty())
        .collect()
}

fn is_root_entry(name: &str) -> bool {
    ROOT_ENTRIES.contains(&name)
}

fn is_top_level_document(name: &str) -> bool {
    const DOCS: [&str; 8] = [
        "README",
        "LICENSE",
        "COPYING",
        "CHANGELOG",
        "AUTHORS",
        "INSTALL",
        "NEWS",
        "NOTICE",
    ];
    let upper = name.to_ascii_uppercase();
    DOCS.iter().any(|doc| {
        upper == *doc
            || upper.starts_with(&format!("{doc}."))
            || upper.starts_with(&format!("{doc}-"))
    })
}

/// True when the payload is laid out like a package rooted at `/`, not an
/// arbitrary source tree. One wrapper directory is allowed, as in a GitHub
/// source archive; top-level release documents and files leave the
/// answer unchanged.
fn is_top_level_installer(name: &str) -> bool {
    const INSTALLERS: [&str; 5] = [
        "install.sh",
        "install",
        "setup.sh",
        "uninstall.sh",
        "update.sh",
    ];
    INSTALLERS.contains(&name.to_ascii_lowercase().as_str())
}

fn has_top_level_executable(members: &[crate::archive::MemberMode]) -> bool {
    members.iter().any(|member| {
        let parts = path_parts(&member.path);
        parts.len() == 1
            && !is_directory(member)
            && member.mode & 0o111 != 0
            && !is_top_level_document(parts[0])
            && !is_top_level_installer(parts[0])
    })
}

pub(super) fn looks_like_prebuilt(members: &[crate::archive::MemberMode]) -> bool {
    let mut roots = BTreeSet::new();
    for member in members {
        let parts = path_parts(&member.path);
        let Some(first) = parts.first() else {
            continue;
        };
        if parts.len() > 1 || is_directory(member) {
            roots.insert((*first).to_string());
        }
    }
    let roots: Vec<String> = roots
        .into_iter()
        .filter(|name| !is_top_level_document(name))
        .collect();
    if has_top_level_executable(members) {
        return true;
    }
    if roots.is_empty() {
        return false;
    }
    if roots.len() > 1 {
        if roots.iter().all(|name| is_root_entry(name)) {
            return true;
        }
        return has_top_level_executable(members);
    }

    let wrapper = &roots[0];
    if is_root_entry(wrapper) {
        return true;
    }
    let mut saw_content = false;
    let mut saw_executable = false;
    let mut saw_non_root_content = false;
    for member in members {
        let parts = path_parts(&member.path);
        if parts.first().copied() != Some(wrapper.as_str()) {
            continue;
        }
        let Some(second) = parts.get(1) else {
            continue;
        };
        if is_top_level_document(second) {
            continue;
        }
        if parts.len() == 2 && !is_directory(member) {
            if member.mode & 0o111 != 0 && !is_top_level_installer(second) {
                saw_executable = true;
            }
            continue;
        }
        if parts.len() <= 1 {
            continue;
        }
        if !is_root_entry(second) {
            saw_non_root_content = true;
            if !is_directory(member) && member.mode & 0o111 != 0 {
                saw_executable = true;
            }
            continue;
        }
        saw_content = true;
    }
    if saw_non_root_content && !saw_executable {
        return false;
    }
    saw_content || saw_executable
}

fn is_directory(member: &crate::archive::MemberMode) -> bool {
    member.path.ends_with('/') || member.mode & 0o170000 == 0o040000
}
