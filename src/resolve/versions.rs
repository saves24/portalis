pub(crate) const ARCH_SEGMENTS: &[&str] = &[
    "x86_64",
    "i686",
    "i386",
    "aarch64",
    "armv7h",
    "armv6h",
    "riscv64",
    "loongarch64",
    "ppc64le",
    "s390x",
    "any",
    "noarch",
    std::env::consts::ARCH,
];

pub(crate) fn version_from_file(file_name: &str, package: &str) -> Option<String> {
    let mut stem = file_name;
    for suffix in [".tar.zst", ".tar.xz", ".tar.gz", ".tar.bz2", ".tgz", ".tar"] {
        if let Some(rest) = stem.strip_suffix(suffix) {
            stem = rest;
            break;
        }
    }
    let rest = stem.strip_prefix(&format!("{package}-"))?;
    // a trailing architecture segment is not part of the version
    let rest = match rest.rsplit_once('-') {
        Some((head, tail)) if ARCH_SEGMENTS.contains(&tail) => head,
        _ => rest,
    };
    if rest.is_empty()
        || !rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
    {
        return None;
    }
    Some(rest.to_string())
}

/// Compare version strings without treating arbitrary non-numeric parts as an
/// error. Returns `None` when neither value can be ordered reliably.
pub(crate) fn compare_versions(left: &str, right: &str) -> Option<std::cmp::Ordering> {
    let left_raw = left;
    let right_raw = right;
    fn tokens(value: &str) -> Vec<&str> {
        value
            .split(|character: char| !character.is_ascii_alphanumeric())
            .filter(|part| !part.is_empty())
            .collect()
    }
    fn order(left: &str, right: &str) -> std::cmp::Ordering {
        match (left.parse::<u64>(), right.parse::<u64>()) {
            (Ok(left), Ok(right)) => left.cmp(&right),
            _ => left.to_ascii_lowercase().cmp(&right.to_ascii_lowercase()),
        }
    }
    let left = tokens(left);
    let right = tokens(right);
    if left.is_empty() || right.is_empty() {
        return None;
    }
    for (left, right) in left.iter().zip(&right) {
        let ordering = order(left, right);
        if ordering != std::cmp::Ordering::Equal {
            return Some(ordering);
        }
    }
    if left.len() == right.len() {
        return Some(std::cmp::Ordering::Equal);
    }
    // A numeric suffix such as 1.0.1 is newer than 1.0. A Debian revision
    // (1.0-1) or stable rebuild (1.0+deb12u1) is also an update, while an
    // alphabetic prerelease such as 1.0-rc1 stays older than 1.0.
    let (longer, left_is_longer) = if left.len() > right.len() {
        (left[right.len()], true)
    } else {
        (right[left.len()], false)
    };
    let longer_raw = if left_is_longer { left_raw } else { right_raw };
    let pre_release = longer
        .chars()
        .any(|character| character.is_ascii_alphabetic())
        && !longer_raw.contains('+');
    let ordering = if pre_release {
        std::cmp::Ordering::Less
    } else {
        std::cmp::Ordering::Greater
    };
    Some(if left_is_longer {
        ordering
    } else {
        ordering.reverse()
    })
}
