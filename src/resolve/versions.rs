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

/// Compare version strings without treating arbitrary non-numeric parts as an
/// error. Returns `None` when neither value can be ordered reliably.
pub(crate) fn compare_versions(left: &str, right: &str) -> Option<std::cmp::Ordering> {
    use std::cmp::Ordering;
    fn split_epoch(value: &str) -> (u64, &str) {
        if let Some((epoch, rest)) = value.split_once(':') {
            if !epoch.is_empty() && epoch.chars().all(|ch| ch.is_ascii_digit()) {
                if let Ok(epoch) = epoch.parse::<u64>() {
                    return (epoch, rest);
                }
            }
        }
        (0, value)
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Part<'a> {
        Tilde,
        Text(&'a str),
    }
    fn parts(value: &str) -> Vec<Part<'_>> {
        let mut parts = Vec::new();
        let mut start: Option<usize> = None;
        for (index, ch) in value.char_indices() {
            if ch == '~' {
                if let Some(first) = start.take() {
                    parts.push(Part::Text(&value[first..index]));
                }
                parts.push(Part::Tilde);
            } else if ch.is_ascii_alphanumeric() {
                if start.is_none() {
                    start = Some(index);
                }
            } else if let Some(first) = start.take() {
                parts.push(Part::Text(&value[first..index]));
            }
        }
        if let Some(first) = start {
            parts.push(Part::Text(&value[first..]));
        }
        parts
    }
    fn order(left: &str, right: &str) -> Ordering {
        match (left.parse::<u64>(), right.parse::<u64>()) {
            (Ok(left), Ok(right)) => left.cmp(&right),
            _ => left.to_ascii_lowercase().cmp(&right.to_ascii_lowercase()),
        }
    }
    let (left_epoch, left_rest) = split_epoch(left);
    let (right_epoch, right_rest) = split_epoch(right);
    if left_epoch != right_epoch {
        return Some(left_epoch.cmp(&right_epoch));
    }
    let left = parts(left_rest);
    let right = parts(right_rest);
    if left.is_empty() || right.is_empty() {
        return None;
    }
    for (left_part, right_part) in left.iter().zip(&right) {
        let ordering = match (left_part, right_part) {
            (Part::Tilde, Part::Tilde) => Ordering::Equal,
            (Part::Tilde, _) => Ordering::Less,
            (_, Part::Tilde) => Ordering::Greater,
            (Part::Text(left), Part::Text(right)) => order(left, right),
        };
        if ordering != Ordering::Equal {
            return Some(ordering);
        }
    }
    if left.len() == right.len() {
        return Some(Ordering::Equal);
    }
    let (longer, left_is_longer) = if left.len() > right.len() {
        (&left[right.len()], true)
    } else {
        (&right[left.len()], false)
    };
    let longer_raw = if left_is_longer {
        left_rest
    } else {
        right_rest
    };
    let pre_release = match longer {
        Part::Tilde => true,
        Part::Text(text) => {
            text.chars()
                .any(|character| character.is_ascii_alphabetic())
                && !longer_raw.contains('+')
        }
    };
    let ordering = if pre_release {
        Ordering::Less
    } else {
        Ordering::Greater
    };
    Some(if left_is_longer {
        ordering
    } else {
        ordering.reverse()
    })
}
