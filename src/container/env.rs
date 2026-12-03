//! The environment a container launcher passes to the package it starts.

/// The search path supplied to a container command.
pub(crate) const PATH: &str = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

/// Host variables passed to the container command.
pub(crate) const PRESERVED: &[&str] = &[
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XAUTHORITY",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "XDG_DATA_DIRS",
    "XDG_CONFIG_DIRS",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TERM",
    "COLORTERM",
];

fn usable(value: &str) -> bool {
    !value.is_empty()
        && !value.contains('\0')
        && !value.contains('\n')
        && !value.contains('\r')
        && !value.contains('\'')
}

fn value(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| usable(value))
}

pub(crate) fn preserved() -> Vec<(&'static str, String)> {
    PRESERVED
        .iter()
        .filter_map(|name| value(name).map(|value| (*name, value)))
        .collect()
}
