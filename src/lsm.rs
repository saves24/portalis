//! Read-only Linux security context inspection and failure explanation.

use std::fs;

const CAP_SYS_ADMIN_MASK: u64 = 1 << 21;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SelinuxState {
    Disabled,
    Permissive,
    Enforcing,
    Unknown,
}

impl SelinuxState {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Permissive => "permissive",
            Self::Enforcing => "enforcing",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessSecurity {
    pub(crate) euid: u32,
    pub(crate) apparmor_enabled: Option<bool>,
    pub(crate) apparmor: Option<String>,
    pub(crate) apparmor_unknown: bool,
    pub(crate) selinux: SelinuxState,
    pub(crate) selinux_context: Option<String>,
    pub(crate) selinux_unknown: bool,
    pub(crate) cap_effective: Option<u64>,
    pub(crate) cap_bounding: Option<u64>,
    pub(crate) seccomp: Option<u32>,
    pub(crate) no_new_privs: bool,
}

impl ProcessSecurity {
    pub(crate) fn cap_sys_admin_available(&self) -> bool {
        self.cap_effective
            .is_some_and(|caps| caps & CAP_SYS_ADMIN_MASK != 0)
            && match self.cap_bounding {
                Some(caps) => caps & CAP_SYS_ADMIN_MASK != 0,
                None => true,
            }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LsmContexts {
    pub(crate) apparmor: Option<String>,
    pub(crate) apparmor_unknown: bool,
    pub(crate) selinux: Option<String>,
    pub(crate) selinux_unknown: bool,
}

fn normalize_profile(value: Option<&str>) -> Option<String> {
    let trimmed = value?.trim_matches(|ch: char| ch.is_whitespace() || ch == '\0');
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unconfined") {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Separates AppArmor and SELinux contexts without guessing when both LSMs are
/// active and only the generic `/proc/self/attr/current` interface exists.
pub(crate) fn interpret_contexts(
    apparmor_enabled: Option<bool>,
    selinux_state: &SelinuxState,
    apparmor_specific: Option<&str>,
    selinux_specific: Option<&str>,
    generic_current: Option<&str>,
) -> LsmContexts {
    let selinux_active = matches!(
        selinux_state,
        SelinuxState::Enforcing | SelinuxState::Permissive
    );
    let apparmor_raw = if apparmor_enabled == Some(true) {
        if let Some(value) = apparmor_specific {
            Some(value)
        } else if !selinux_active {
            generic_current
        } else {
            None
        }
    } else {
        None
    };
    let apparmor = normalize_profile(apparmor_raw);
    let apparmor_unknown =
        apparmor_enabled.is_none() || (apparmor_enabled == Some(true) && apparmor_raw.is_none());
    let selinux_raw = if selinux_active {
        if let Some(value) = selinux_specific {
            Some(value)
        } else if apparmor_enabled != Some(true) {
            generic_current
        } else {
            None
        }
    } else {
        None
    };
    let selinux = normalize_profile(selinux_raw);
    let selinux_unknown =
        selinux_state == &SelinuxState::Unknown || (selinux_active && selinux_raw.is_none());
    LsmContexts {
        apparmor,
        apparmor_unknown,
        selinux,
        selinux_unknown,
    }
}

fn read_trimmed(path: &str) -> Option<String> {
    let value = fs::read_to_string(path).ok()?;
    let trimmed = value.trim_matches(|ch: char| ch.is_whitespace() || ch == '\0');
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn read_optional_context(path: &str) -> Option<String> {
    let value = fs::read_to_string(path).ok()?;
    Some(
        value
            .trim_matches(|ch: char| ch.is_whitespace() || ch == '\0')
            .to_string(),
    )
}

fn parse_status_u64(field: &str) -> Option<u64> {
    u64::from_str_radix(field.trim(), 16).ok()
}

fn parse_proc_status() -> (u32, Option<u64>, Option<u64>, Option<u32>, bool) {
    let text = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut uid = unsafe { libc::geteuid() };
    let mut cap_effective = None;
    let mut cap_bounding = None;
    let mut seccomp = None;
    let mut no_new_privs = false;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match key {
            "Uid" => {
                if let Some(parsed) = value
                    .split_whitespace()
                    .nth(1)
                    .and_then(|field| field.parse::<u32>().ok())
                {
                    uid = parsed;
                }
            }
            "CapEff" => cap_effective = parse_status_u64(value),
            "CapBnd" => cap_bounding = parse_status_u64(value),
            "Seccomp" => seccomp = value.trim().parse::<u32>().ok(),
            "NoNewPrivs" => no_new_privs = value.trim() == "1",
            _ => {}
        }
    }
    (uid, cap_effective, cap_bounding, seccomp, no_new_privs)
}

fn read_selinux_state() -> SelinuxState {
    match read_trimmed("/sys/fs/selinux/enforce") {
        Some(value) if value == "1" => SelinuxState::Enforcing,
        Some(value) if value == "0" => SelinuxState::Permissive,
        Some(_) => SelinuxState::Unknown,
        None if !std::path::Path::new("/sys/fs/selinux").exists() => SelinuxState::Disabled,
        None => SelinuxState::Unknown,
    }
}

fn apparmor_enabled() -> Option<bool> {
    match fs::read_to_string("/sys/module/apparmor/parameters/enabled") {
        Ok(value) => match value.trim() {
            "Y" | "y" => Some(true),
            "N" | "n" => Some(false),
            _ => None,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match fs::symlink_metadata("/sys/kernel/security/apparmor") {
                Ok(_) => Some(true),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(false),
                Err(_) => None,
            }
        }
        Err(_) => None,
    }
}

pub(crate) fn current() -> ProcessSecurity {
    let (euid, cap_effective, cap_bounding, seccomp, no_new_privs) = parse_proc_status();
    let aa_enabled = apparmor_enabled();
    let selinux = read_selinux_state();
    let aa_specific = read_optional_context("/proc/self/attr/apparmor/current");
    let selinux_specific = read_optional_context("/proc/self/attr/selinux/current");
    let generic = read_optional_context("/proc/self/attr/current");
    let contexts = interpret_contexts(
        aa_enabled,
        &selinux,
        aa_specific.as_deref(),
        selinux_specific.as_deref(),
        generic.as_deref(),
    );
    ProcessSecurity {
        euid,
        apparmor_enabled: aa_enabled,
        apparmor: contexts.apparmor,
        apparmor_unknown: contexts.apparmor_unknown,
        selinux,
        selinux_context: contexts.selinux,
        selinux_unknown: contexts.selinux_unknown,
        cap_effective,
        cap_bounding,
        seccomp,
        no_new_privs,
    }
}

pub(crate) fn loaded_apparmor_profiles() -> Vec<(String, String)> {
    let text = fs::read_to_string("/sys/kernel/security/apparmor/profiles").unwrap_or_default();
    let mut profiles = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some((name, mode)) = line.rsplit_once(" (") else {
            continue;
        };
        let mode = mode.trim_end_matches(')').trim().to_string();
        if !name.is_empty() {
            profiles.push((name.to_string(), mode));
        }
    }
    profiles
}

pub(crate) fn describe_current() -> String {
    let security = current();
    let apparmor = security.apparmor.as_deref().unwrap_or("unconfined");
    let selinux = security.selinux.as_str();
    let context = security.selinux_context.as_deref().unwrap_or("unknown");
    format!(
        "euid={} apparmor_enabled={:?} apparmor={} apparmor_unknown={} selinux={} selinux_context={} selinux_unknown={} cap_sys_admin={} seccomp={} no_new_privs={}",
        security.euid,
        security.apparmor_enabled,
        apparmor,
        security.apparmor_unknown,
        selinux,
        context,
        security.selinux_unknown,
        security.cap_sys_admin_available(),
        security.seccomp.unwrap_or(0),
        security.no_new_privs
    )
}

pub(crate) fn explain_failure(operation: &str, error: &std::io::Error) -> String {
    let security = current();
    let kind = error.kind();
    let raw = error
        .raw_os_error()
        .map_or_else(String::new, |code| format!(" (errno {code})"));
    let mut causes = Vec::new();
    if let Some(profile) = security.apparmor.as_deref() {
        causes.push(format!(
            "AppArmor profile '{profile}' is confined and may deny {operation}"
        ));
    }
    if security.apparmor_unknown && matches!(kind, std::io::ErrorKind::PermissionDenied) {
        causes.push(format!(
            "AppArmor state or context could not be confirmed (enabled={:?}); the cause of {operation} is unknown",
            security.apparmor_enabled
        ));
    }
    if security.selinux == SelinuxState::Enforcing {
        causes.push(format!(
            "SELinux is enforcing for context '{}' and may deny {operation}; check AVC denials (ausearch -m avc / journalctl -k) and an explicit policy transition",
            security.selinux_context.as_deref().unwrap_or("unknown")
        ));
    }
    if security.selinux_unknown && matches!(kind, std::io::ErrorKind::PermissionDenied) {
        causes.push(format!(
            "SELinux state or context could not be confirmed (state={}); the cause of {operation} is unknown",
            security.selinux.as_str()
        ));
    }
    if matches!(kind, std::io::ErrorKind::PermissionDenied) && !security.cap_sys_admin_available() {
        causes.push(
            "CAP_SYS_ADMIN is unavailable in CapEff/CapBnd; a systemd CapabilityBoundingSet= or store restriction prevents mount-namespace setup"
                .to_string(),
        );
    }
    if security.euid != 0 {
        causes.push(format!(
            "euid is {}; non-root systemd User/Group/DynamicUser identities are preserved and the store host view is fail-closed",
            security.euid
        ));
    }
    if security.seccomp == Some(2) && matches!(kind, std::io::ErrorKind::PermissionDenied) {
        causes.push(
            "seccomp is active; a systemd SystemCallFilter= may block unshare/mount/mount_setattr"
                .to_string(),
        );
    }
    if security.no_new_privs {
        causes.push("NoNewPrivileges=yes is active and was preserved".to_string());
    }
    if causes.is_empty() {
        return format!("{operation} failed: {error}{raw}");
    }
    format!("{operation} failed: {error}{raw}; {}", causes.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selinux_state_strings_are_stable() {
        assert_eq!(SelinuxState::Disabled.as_str(), "disabled");
        assert_eq!(SelinuxState::Permissive.as_str(), "permissive");
        assert_eq!(SelinuxState::Enforcing.as_str(), "enforcing");
        assert_eq!(SelinuxState::Unknown.as_str(), "unknown");
    }

    #[test]
    fn capability_mask_requires_effective_and_bounding_sys_admin() {
        let yes = ProcessSecurity {
            euid: 0,
            apparmor_enabled: Some(false),
            apparmor: None,
            apparmor_unknown: false,
            selinux: SelinuxState::Disabled,
            selinux_context: None,
            selinux_unknown: false,
            cap_effective: Some(CAP_SYS_ADMIN_MASK),
            cap_bounding: Some(CAP_SYS_ADMIN_MASK),
            seccomp: Some(0),
            no_new_privs: false,
        };
        assert!(yes.cap_sys_admin_available());
        let bounded = ProcessSecurity {
            cap_bounding: Some(0),
            ..yes.clone()
        };
        assert!(!bounded.cap_sys_admin_available());
    }

    #[test]
    fn context_classification_handles_apparmor_selinux_and_unknown() {
        let aa_only = interpret_contexts(
            Some(true),
            &SelinuxState::Disabled,
            None,
            None,
            Some("app-profile"),
        );
        assert_eq!(aa_only.apparmor.as_deref(), Some("app-profile"));
        assert!(aa_only.selinux.is_none());
        assert!(!aa_only.apparmor_unknown);

        let selinux_only = interpret_contexts(
            Some(false),
            &SelinuxState::Enforcing,
            None,
            None,
            Some("system_u:system_r:app_t:s0"),
        );
        assert!(selinux_only.apparmor.is_none());
        assert_eq!(
            selinux_only.selinux.as_deref(),
            Some("system_u:system_r:app_t:s0")
        );
        assert!(!selinux_only.apparmor_unknown);

        let both_specific = interpret_contexts(
            Some(true),
            &SelinuxState::Enforcing,
            Some("app-profile"),
            Some("system_u:system_r:app_t:s0"),
            None,
        );
        assert_eq!(both_specific.apparmor.as_deref(), Some("app-profile"));
        assert_eq!(
            both_specific.selinux.as_deref(),
            Some("system_u:system_r:app_t:s0")
        );
        assert!(!both_specific.apparmor_unknown && !both_specific.selinux_unknown);

        let both_generic_detail = interpret_contexts(
            Some(true),
            &SelinuxState::Enforcing,
            None,
            None,
            Some("ambiguous-context"),
        );
        assert!(both_generic_detail.apparmor.is_none());
        assert!(both_generic_detail.selinux.is_none());
        assert!(both_generic_detail.apparmor_unknown);
        assert!(both_generic_detail.selinux_unknown);

        let neither = interpret_contexts(Some(false), &SelinuxState::Disabled, None, None, None);
        assert!(neither.apparmor.is_none() && neither.selinux.is_none());
        assert!(!neither.apparmor_unknown && !neither.selinux_unknown);

        let aa_unknown = interpret_contexts(Some(true), &SelinuxState::Disabled, None, None, None);
        assert!(aa_unknown.apparmor.is_none());
        assert!(aa_unknown.apparmor_unknown);

        let selinux_unknown = interpret_contexts(
            Some(false),
            &SelinuxState::Unknown,
            None,
            None,
            Some("some-context"),
        );
        assert!(selinux_unknown.selinux_unknown);
    }

    #[test]
    fn failure_explanation_names_operation_and_unknown_lsm() {
        let error = std::io::Error::from_raw_os_error(libc::EPERM);
        let explanation = explain_failure("creating a mount namespace", &error);
        assert!(explanation.contains("creating a mount namespace"));
        assert!(explanation.contains("failed"));
    }
}
