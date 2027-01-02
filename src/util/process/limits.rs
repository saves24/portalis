//! CPU and memory job limit detection.

/// Parallel job count, set by the build and passed to the tools as `MAKEFLAGS`.
static JOB_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Pins the worker count for this process; zero means "use every core".
pub fn set_jobs(count: usize) {
    JOB_COUNT.store(count, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn jobs_for(cores: usize, available_memory: Option<u64>) -> usize {
    let cores = cores.max(1);
    let Some(available) = available_memory else {
        return (cores / 2).max(1);
    };
    const JOB_MEMORY_BYTES: u64 = 512 * 1024 * 1024;
    // budget = floor(3 * available / 4)
    let budget = (available / 4)
        .saturating_mul(3)
        .saturating_add((available % 4).saturating_mul(3) / 4);
    let slots = usize::try_from(budget / JOB_MEMORY_BYTES).unwrap_or(usize::MAX);
    let by_memory = slots.max(1);
    cores.min(by_memory).max(1)
}

pub(crate) fn parse_cpu_list(value: &str) -> Option<usize> {
    let mut count = 0usize;
    for part in value.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start, end)) = part.split_once('-') {
            let start: u64 = start.trim().parse().ok()?;
            let end: u64 = end.trim().parse().ok()?;
            if end < start {
                return None;
            }
            let span = usize::try_from(end - start + 1).ok()?;
            count = count.checked_add(span)?;
        } else {
            part.parse::<u64>().ok()?;
            count = count.checked_add(1)?;
        }
    }
    (count > 0).then_some(count)
}

fn meminfo_available_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    text.lines().find_map(|line| {
        let rest = line.strip_prefix("MemAvailable:")?;
        let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
        Some(kb.saturating_mul(1024))
    })
}

fn read_cgroup_number(path: &std::path::Path) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

pub(crate) fn memory_limit_from_dirs(dirs: &[std::path::PathBuf], v2: bool) -> Option<u64> {
    let mut remaining_values = Vec::new();
    for dir in dirs {
        let (limit_file, current_file) = if v2 {
            ("memory.max", "memory.current")
        } else {
            ("memory.limit_in_bytes", "memory.usage_in_bytes")
        };
        let limit_text = match std::fs::read_to_string(dir.join(limit_file)) {
            Ok(value) => value,
            Err(_) => continue,
        };
        let limit = if v2 {
            if limit_text.trim() == "max" {
                continue;
            }
            match limit_text.trim().parse::<u64>() {
                Ok(value) => value,
                Err(_) => continue,
            }
        } else {
            match limit_text.trim().parse::<u64>() {
                Ok(value) if value > 0 && value < (1u64 << 60) => value,
                _ => continue,
            }
        };
        let Some(current) = read_cgroup_number(&dir.join(current_file)) else {
            continue;
        };
        remaining_values.push(limit.saturating_sub(current));
    }
    remaining_values.into_iter().min()
}

pub(crate) fn cpu_limit_from_dirs(dirs: &[std::path::PathBuf], v2: bool) -> Option<usize> {
    let mut values = Vec::new();
    for dir in dirs {
        let (quota, period) = if v2 {
            let Ok(text) = std::fs::read_to_string(dir.join("cpu.max")) else {
                continue;
            };
            let mut parts = text.split_whitespace();
            let Some(quota_text) = parts.next() else {
                continue;
            };
            if quota_text == "max" {
                continue;
            }
            let Ok(quota) = quota_text.parse::<u64>() else {
                continue;
            };
            let Some(period) = parts.next().and_then(|value| value.parse::<u64>().ok()) else {
                continue;
            };
            (quota, period)
        } else {
            let quota = std::fs::read_to_string(dir.join("cpu.cfs_quota_us"))
                .ok()
                .and_then(|value| value.trim().parse::<i64>().ok());
            let period = read_cgroup_number(&dir.join("cpu.cfs_period_us"));
            let (Some(quota), Some(period)) = (quota, period) else {
                continue;
            };
            if quota <= 0 || period == 0 {
                continue;
            }
            (quota as u64, period)
        };
        if period == 0 {
            continue;
        }
        values.push((quota / period).max(1));
    }
    values
        .into_iter()
        .min()
        .and_then(|value| usize::try_from(value).ok())
}

pub(crate) fn cpuset_limit_from_dirs(dirs: &[std::path::PathBuf], v2: bool) -> Option<usize> {
    let names: &[&str] = if v2 {
        &["cpuset.cpus.effective", "cpuset.cpus"]
    } else {
        &["cpuset.effective_cpus", "cpuset.cpus"]
    };
    let mut values = Vec::new();
    for dir in dirs {
        for name in names {
            if let Ok(text) = std::fs::read_to_string(dir.join(name)) {
                if let Some(count) = parse_cpu_list(&text) {
                    values.push(count);
                    break;
                }
            }
        }
    }
    values.into_iter().min()
}

struct CgroupMount {
    fstype: String,
    root: String,
    point: std::path::PathBuf,
    controllers: Vec<String>,
}

fn cgroup_mounts() -> Vec<CgroupMount> {
    let Ok(text) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return Vec::new();
    };
    let mut mounts = Vec::new();
    for line in text.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<&str> = left.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        if right_fields.len() < 2 {
            continue;
        }
        let fstype = right_fields[0];
        if !matches!(fstype, "cgroup2" | "cgroup") {
            continue;
        }
        let root = fields[3].to_string();
        let point = std::path::PathBuf::from(fields[4]);
        let mut controllers = Vec::new();
        for field in fields.iter().skip(5).chain(right_fields.iter().skip(2)) {
            for token in field.split(',') {
                if matches!(token, "memory" | "cpu" | "cpuset" | "cpuacct") {
                    controllers.push(token.to_string());
                }
            }
        }
        mounts.push(CgroupMount {
            fstype: fstype.to_string(),
            root,
            point,
            controllers,
        });
    }
    mounts
}

fn cgroup_current_dirs(controller: Option<&str>, v2: bool) -> Vec<std::path::PathBuf> {
    let Ok(text) = std::fs::read_to_string("/proc/self/cgroup") else {
        return Vec::new();
    };
    let mut v2_path: Option<String> = None;
    let mut v1_paths: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.splitn(3, ':').collect();
        if fields.len() != 3 {
            continue;
        }
        if fields[0] == "0" && fields[1].is_empty() {
            v2_path = Some(fields[2].to_string());
        } else {
            for name in fields[1].split(',') {
                v1_paths.insert(name.to_string(), fields[2].to_string());
            }
        }
    }
    let path = if v2 {
        v2_path
    } else {
        controller.and_then(|name| v1_paths.get(name).cloned())
    };
    let Some(path) = path else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    for mount in cgroup_mounts() {
        if v2 {
            if mount.fstype != "cgroup2" {
                continue;
            }
        } else {
            if mount.fstype != "cgroup" {
                continue;
            }
            if controller.is_some_and(|name| !mount.controllers.iter().any(|item| item == name)) {
                continue;
            }
        }
        let relative = std::path::Path::new(&path)
            .strip_prefix(std::path::Path::new(&mount.root))
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|_| std::path::PathBuf::from(path.trim_start_matches('/')));
        let mut current = mount.point.join(&relative);
        if !current.is_dir() {
            current = mount.point.join(path.trim_start_matches('/'));
        }
        if !current.is_dir() {
            current = mount.point.clone();
        }
        loop {
            dirs.push(current.clone());
            if current == mount.point {
                break;
            }
            let Some(parent) = current.parent() else {
                break;
            };
            if !parent.starts_with(&mount.point) {
                break;
            }
            current = parent.to_path_buf();
        }
    }
    dirs.sort();
    dirs.dedup();
    dirs
}

fn cgroup_available_memory_bytes() -> Option<u64> {
    let v2_dirs = cgroup_current_dirs(None, true);
    let v1_dirs = cgroup_current_dirs(Some("memory"), false);
    let v2 = memory_limit_from_dirs(&v2_dirs, true);
    let v1 = memory_limit_from_dirs(&v1_dirs, false);
    match (v2, v1) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    }
}

fn available_memory_bytes() -> Option<u64> {
    let host = meminfo_available_bytes();
    let cgroup = cgroup_available_memory_bytes();
    match (host, cgroup) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    }
}

fn cpu_capacity() -> usize {
    let base = jobs_base_cpus();
    let mut capacity = base.max(1);
    if let Some(limit) = cpu_limit_from_dirs(&cgroup_current_dirs(None, true), true) {
        capacity = capacity.min(limit);
    }
    if let Some(limit) = cpu_limit_from_dirs(&cgroup_current_dirs(Some("cpu"), false), false) {
        capacity = capacity.min(limit);
    }
    if let Some(limit) = cpuset_limit_from_dirs(&cgroup_current_dirs(None, true), true) {
        capacity = capacity.min(limit);
    }
    if let Some(limit) = cpuset_limit_from_dirs(&cgroup_current_dirs(Some("cpuset"), false), false)
    {
        capacity = capacity.min(limit);
    }
    capacity.max(1)
}

fn jobs_base_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

pub fn jobs() -> usize {
    let pinned = JOB_COUNT.load(std::sync::atomic::Ordering::Relaxed);
    if pinned > 0 {
        return pinned;
    }
    jobs_for(cpu_capacity(), available_memory_bytes())
}
