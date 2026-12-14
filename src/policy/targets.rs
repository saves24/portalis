//! Host paths the manager keeps out of manifests, links and live paths.

use super::walk::normalize;
use anyhow::{bail, Result};
use std::path::Path;

const SENSITIVE_TARGETS: &[&str] = &[
    "/boot",
    "/dev",
    "/etc/fstab",
    "/etc/gshadow",
    "/etc/group",
    "/etc/hostname",
    "/etc/hosts",
    "/etc/machine-id",
    "/etc/nsswitch.conf",
    "/etc/os-release",
    "/etc/resolv.conf",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/passwd",
    "/etc/ld.so.preload",
    "/etc/ssh/sshd_config",
    "/etc/ssh/ssh_host_rsa_key",
    "/etc/ssh/ssh_host_ecdsa_key",
    "/etc/ssh/ssh_host_ed25519_key",
    "/etc/ssl/private",
    "/etc/sysctl.conf",
    "/etc/timezone",
    "/home",
    "/proc",
    "/root",
    "/run",
    "/sys",
];

const LINK_PROTECTED_TARGETS: &[&str] = &[
    "/boot",
    "/dev",
    "/home",
    "/proc",
    "/root",
    "/run",
    "/sys",
    "/tmp",
    "/var",
    "/usr/lib/portalis",
    "/usr/lib/systemd",
    "/lib/systemd",
];

const SYSTEMD_UNIT_DIRS: &[&str] = &["usr/lib/systemd", "lib/systemd"];
const SYSTEMD_UNIT_SUFFIXES: &[&str] = &[
    "service",
    "socket",
    "device",
    "mount",
    "automount",
    "swap",
    "target",
    "path",
    "timer",
    "slice",
    "scope",
];

const RESERVED_TARGETS: &[&str] = &[
    "/usr/bin/bwrap",
    "/bin/bwrap",
    "/usr/bin/ldconfig",
    "/usr/sbin/ldconfig",
    "/sbin/ldconfig",
    "/usr/bin/tar",
    "/bin/tar",
    "/usr/bin/patch",
    "/usr/bin/make",
    "/usr/bin/gzip",
    "/usr/bin/xz",
    "/usr/bin/zstd",
    "/usr/bin/bzip2",
    "/usr/bin/uname",
    "/usr/bin/ldd",
    "/usr/bin/cc",
    "/usr/bin/c++",
    "/usr/bin/rustc",
    "/usr/bin/mount",
    "/usr/bin/umount",
    "/usr/bin/chroot",
    "/usr/bin/systemctl",
    "/usr/bin/gtk-update-icon-cache",
    "/usr/sbin/mount",
    "/usr/sbin/umount",
    "/usr/bin/gcc",
    "/usr/bin/g++",
    "/usr/bin/clang",
    "/usr/bin/clang++",
    "/usr/bin/cargo",
    "/usr/bin/pkg-config",
    "/usr/bin/cmake",
    "/usr/bin/meson",
    "/usr/bin/ninja",
    "/usr/bin/bash",
    "/usr/bin/sh",
    "/bin/bash",
    "/bin/sh",
];

const PROTECTED_TARGETS: &[&str] = &[
    "/etc/apt",
    "/etc/dbus-1/system.d",
    "/etc/ssh/sshd_config.d",
    "/etc/tmpfiles.d",
    "/usr/lib/modprobe.d",
    "/usr/lib/udev",
    "/var/spool/anacron",
    "/var/spool/at",
    "/var/spool/cron",
    "/usr/local",
    "/etc/portalis",
    "/etc/update-motd.d",
    "/etc/grub.d",
    "/etc/initramfs-tools",
    "/etc/systemd/system-generators",
    "/etc/systemd/system.conf.d",
    "/etc/sysctl.d",
    "/etc/modules-load.d",
    "/etc/ssl/certs",
    "/etc/ca-certificates",
    "/etc/pki",
    "/etc/sudoers.d",
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/crontab",
    "/etc/udev",
    "/etc/logrotate.d",
    "/etc/modprobe.d",
    "/etc/polkit-1",
    "/etc/bashrc",
    "/etc/profile.d",
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/environment",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ld.so.cache",
    "/etc/systemd/system",
    "/etc/systemd/system.conf",
    "/etc/systemd/user.conf",
    "/etc/init.d",
    "/etc/rc0.d",
    "/etc/rc1.d",
    "/etc/rc2.d",
    "/etc/rc3.d",
    "/etc/rc4.d",
    "/etc/rc5.d",
    "/etc/rc6.d",
    "/etc/rcS.d",
    "/etc/default/grub",
    "/etc/kernel",
    "/etc/dracut.conf.d",
    "/etc/pam.d",
    "/etc/security",
    "/etc/rc.local",
    "/usr/lib/tmpfiles.d",
    "/usr/lib/sysctl.d",
    "/usr/lib/sysusers.d",
    "/usr/lib/binfmt.d",
    "/var/lib/portalis",
    "/var/db/portalis",
    "/var/log/portalis",
    crate::paths::VAR_ROOT,
    "/usr/lib/portalis",
    "/usr/lib/systemd",
    "/lib/systemd",
    "/usr/bin/moirse",
    "/usr/bin/portalis",
];

const HELPER_NAMES: &[&str] = &[
    "apk",
    "ar",
    "autoconf",
    "automake",
    "bash",
    "bwrap",
    "bzip2",
    "c++",
    "cargo",
    "cc",
    "chroot",
    "clang",
    "clang++",
    "cmake",
    "dpkg",
    "dpkg-deb",
    "dpkg-query",
    "g++",
    "gcc",
    "gpg",
    "gzip",
    "gtk-update-icon-cache",
    "ld",
    "ldconfig",
    "ldd",
    "make",
    "meson",
    "mount",
    "ninja",
    "pacman",
    "patch",
    "pkg-config",
    "prlimit",
    "rpm",
    "rpmkeys",
    "rustc",
    "sh",
    "systemctl",
    "systemd-run",
    "tar",
    "umount",
    "uname",
    "vercmp",
    "xz",
    "zstd",
];

const HELPER_DIRS: &[&str] = &["usr/bin", "bin", "usr/sbin", "sbin"];

/// True when a path names a host helper that the manager executes as root.
pub(super) fn is_reserved_helper(path: &str) -> bool {
    let normalized = normalize(path);
    let helper = Path::new(&normalized);
    let Some(parent) = helper.parent().and_then(|parent| parent.to_str()) else {
        return false;
    };
    let Some(name) = helper.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    HELPER_DIRS.contains(&parent) && HELPER_NAMES.contains(&name)
}

fn systemd_unit_name(path: &str) -> Option<String> {
    let normalized = normalize(path);
    for base in SYSTEMD_UNIT_DIRS {
        let Some(rest) = normalized
            .strip_prefix(base)
            .and_then(|rest| rest.strip_prefix('/'))
            .and_then(|rest| rest.strip_prefix("system/"))
        else {
            continue;
        };
        if rest.is_empty() || rest.contains('/') {
            continue;
        }
        if SYSTEMD_UNIT_SUFFIXES
            .iter()
            .any(|suffix| rest.ends_with(&format!(".{suffix}")))
        {
            return Some(rest.to_string());
        }
    }
    None
}

/// True for a standard systemd unit file directly below a package-owned
/// system unit directory. Drop-ins, generator directories and `/etc` units
/// stay outside this exception.
pub(crate) fn is_systemd_unit_file(path: &str) -> bool {
    systemd_unit_name(path).is_some()
}

/// The unit name a standard package-owned systemd unit path carries.
pub(crate) fn installed_systemd_unit_name(path: &str) -> Option<String> {
    systemd_unit_name(path)
}

/// Directories a prebuilt package needs before it can place a standard unit.
fn is_systemd_unit_directory(path: &str) -> bool {
    let normalized = normalize(path);
    SYSTEMD_UNIT_DIRS.iter().any(|base| {
        normalized == *base
            || normalized
                .strip_prefix(base)
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|rest| rest == "system")
    })
}

fn is_systemd_package_path(path: &str) -> bool {
    let normalized = normalize(path);
    // Never let a `..`, `.`, double separator, or trailing separator be
    // normalized into the unit exception; the raw manifest path must already
    // name the package-owned directory or unit exactly.
    if normalized != path.trim_start_matches('/') {
        return false;
    }
    is_systemd_unit_directory(&normalized) || is_systemd_unit_file(&normalized)
}

/// True when the operator accepts protected host paths for this command.
pub(crate) fn allow_protected_paths() -> bool {
    crate::util::root_env_flag("PORTALIS_ALLOW_PROTECTED_PATHS")
        || INTERNAL_ALLOW_PROTECTED.with(|depth| depth.get() > 0)
}

/// True while the current thread is inside a prebuilt-package import.
pub(crate) fn allow_protected_for_prebuilt_active() -> bool {
    INTERNAL_ALLOW_PROTECTED.with(|depth| depth.get() > 0)
}

/// Paths a prebuilt import may not own even when ordinary protected paths are
/// open for package files.  Manager state and the loader, shell, service and
/// privilege-management paths stay closed.
pub(crate) fn prebuilt_forbidden_path(path: &str, package: Option<&str>) -> bool {
    let normalized = normalize(path);
    if is_reserved_helper(path) {
        return true;
    }
    if is_systemd_package_path(path) {
        return false;
    }
    let chrome = matches!(
        package,
        Some("google-chrome") | Some("google-chrome-stable")
    );
    if chrome && normalized == "etc/cron.daily" {
        return false;
    }
    if let Some(name) = normalized.strip_prefix("etc/cron.daily/") {
        if chrome && (name == "google-chrome" || name == "google-chrome-stable") {
            return false;
        }
    }
    SENSITIVE_TARGETS
        .iter()
        .chain(PROTECTED_TARGETS.iter())
        .chain(LINK_PROTECTED_TARGETS.iter())
        .any(|target| {
            let target = target.trim_start_matches('/');
            normalized == target || normalized.starts_with(&format!("{target}/"))
        })
}

/// Links to host-sensitive targets stay protected even for prebuilt imports.
pub(crate) fn allow_protected_links() -> bool {
    crate::util::root_env_flag("PORTALIS_ALLOW_PROTECTED_PATHS")
}

thread_local! {
    static INTERNAL_ALLOW_PROTECTED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

pub(crate) struct ProtectedScope;

impl Drop for ProtectedScope {
    fn drop(&mut self) {
        INTERNAL_ALLOW_PROTECTED.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

pub(crate) fn allow_protected_for_prebuilt() -> ProtectedScope {
    INTERNAL_ALLOW_PROTECTED.with(|depth| depth.set(depth.get().saturating_add(1)));
    ProtectedScope
}

/// True when a live path is reserved for the manager or a root helper.
pub(crate) fn is_protected_path(path: &str) -> bool {
    let path = normalize(path);
    SENSITIVE_TARGETS
        .iter()
        .chain(PROTECTED_TARGETS.iter())
        .chain(RESERVED_TARGETS.iter())
        .any(|sensitive| {
            let sensitive = sensitive.trim_start_matches('/');
            path == sensitive || path.starts_with(&format!("{sensitive}/"))
        })
}

/// True when a live link target names a protected host location.
pub(crate) fn is_protected_link_target(
    path: &str,
    store_path: Option<&Path>,
    target_root: &Path,
) -> bool {
    if target_root != Path::new("/") && Path::new(path).starts_with(target_root) {
        return false;
    }
    if let Some(store_path) = store_path {
        if Path::new(path).starts_with(store_path) {
            return false;
        }
    }
    let path = normalize(path);
    LINK_PROTECTED_TARGETS.iter().any(|target| {
        let target = target.trim_start_matches('/');
        path == target || path.starts_with(&format!("{target}/"))
    })
}

/// Rejects manifest paths that land on host-sensitive locations.
pub(super) fn validate_sensitive_path(path: &str, package: Option<&str>) -> Result<()> {
    let normalized = normalize(path);
    if is_reserved_helper(path) {
        bail!("manifest path is a reserved host helper: {path}");
    }
    if RESERVED_TARGETS.iter().any(|reserved| {
        let reserved = reserved.trim_start_matches('/');
        normalized == reserved
    }) {
        bail!("manifest path is reserved for a host helper: {path}");
    }
    if !allow_protected_paths() && is_protected_path(path) {
        bail!("manifest path points at a host-sensitive path: {path}");
    }
    if allow_protected_for_prebuilt_active() && prebuilt_forbidden_path(path, package) {
        bail!("prebuilt package path is reserved for the host or manager: {path}");
    }
    Ok(())
}
