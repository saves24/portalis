//! Terminal progress display for package installation.

use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

use crate::util;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Prebuilt,
    Source,
    // Bundle feature is disabled until complete: keep the variants and their
    // progress plumbing for later reuse (allow only while the CLI is hidden).
    #[allow(dead_code)]
    BundleExport,
    #[allow(dead_code)]
    BundleImport,
}

struct State {
    enabled: bool,
    tty: bool,
    active: bool,
    done: bool,
    header_printed: bool,
    name: String,
    version: String,
    scope: &'static str,
    kind: Kind,
    phase: usize,
    fraction: Option<(u64, u64)>,
    milestone: u32,
    spin: usize,
    line_drawn: bool,
    store_flow: bool,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

const PREBUILT_LABELS: [&str; 5] = [
    "Checking package",
    "Extracting files",
    "Analyzing package",
    "Preparing installation",
    "Activating package",
];
const SOURCE_LABELS: [&str; 5] = [
    "Checking package",
    "Extracting source",
    "Preparing build",
    "Compiling",
    "Installing",
];
const BUNDLE_EXPORT_LABELS: [&str; 5] = [
    "Collecting stores",
    "Writing manifest",
    "Packing bundle",
    "Finalizing bundle",
    "Done",
];
const BUNDLE_IMPORT_LABELS: [&str; 5] = [
    "Checking bundle",
    "Verifying stores",
    "Publishing stores",
    "Activating profile",
    "Finalizing import",
];
const SPINNER: [&str; 4] = ["   ", ".  ", ".. ", "..."];
const BAR_WIDTH: usize = 20;

fn labels(kind: Kind) -> &'static [&'static str; 5] {
    match kind {
        Kind::Prebuilt => &PREBUILT_LABELS,
        Kind::Source => &SOURCE_LABELS,
        Kind::BundleExport => &BUNDLE_EXPORT_LABELS,
        Kind::BundleImport => &BUNDLE_IMPORT_LABELS,
    }
}

fn is_tty() -> bool {
    use std::io::IsTerminal;
    std::io::stderr().is_terminal()
}

fn with_state<R>(default: R, f: impl FnOnce(&mut State) -> R) -> R {
    let Ok(mut guard) = STATE.lock() else {
        return default;
    };
    match guard.as_mut() {
        Some(state) => f(state),
        None => default,
    }
}

fn flush() {
    let _ = std::io::stderr().flush();
}

fn bar(pct: u32) -> String {
    let filled = (pct as usize * BAR_WIDTH) / 100;
    format!("{}{}", "█".repeat(filled), "░".repeat(BAR_WIDTH - filled))
}

fn status_text(state: &State) -> String {
    if let Some((done, total)) = state.fraction {
        if let Some(pct) = done.min(total).saturating_mul(100).checked_div(total) {
            return format!("{} {:>3}%", bar(pct as u32), pct);
        }
    }
    SPINNER[state.spin % SPINNER.len()].to_string()
}

fn active_line(state: &State) -> String {
    let label = labels(state.kind)
        .get(state.phase)
        .copied()
        .unwrap_or_else(|| labels(state.kind).first().copied().unwrap_or("Working"));
    format!(
        "[{}/5] {:<24} {}",
        state.phase + 1,
        label,
        status_text(state)
    )
}

fn print_header(state: &mut State) {
    if state.header_printed {
        return;
    }
    let action = match state.kind {
        Kind::Prebuilt | Kind::Source => "Installing",
        Kind::BundleExport => "Exporting",
        Kind::BundleImport => "Importing",
    };
    if state.version.is_empty() {
        eprintln!("{} {} ({})", action, state.name, state.scope);
    } else {
        eprintln!(
            "{} {} {} ({})",
            action, state.name, state.version, state.scope
        );
    }
    eprintln!();
    state.header_printed = true;
}

fn draw_active(state: &mut State) {
    if !state.tty {
        return;
    }
    print_header(state);
    eprint!("\r\x1b[2K{}", active_line(state));
    flush();
    state.line_drawn = true;
}

fn finish_phase(state: &mut State) {
    if let Some(label) = labels(state.kind).get(state.phase).copied() {
        print_header(state);
        if state.tty {
            eprint!("\r\x1b[2K");
        }
        eprintln!("[{}/5] {:<24} ✓", state.phase + 1, label);
        flush();
        state.line_drawn = false;
    }
}

fn finish_phases(state: &mut State) {
    while state.phase < 5 {
        finish_phase(state);
        state.phase += 1;
        state.fraction = None;
        state.milestone = 25;
    }
    state.line_drawn = false;
}

fn apply_fraction(state: &mut State, done: u64, total: u64) {
    if !state.enabled || !state.active || state.done || total == 0 {
        return;
    }
    let done = done.min(total);
    state.fraction = Some((done, total));
    if state.tty {
        draw_active(state);
    } else {
        let pct = done.saturating_mul(100).checked_div(total).unwrap_or(0) as u32;
        while pct >= state.milestone && state.milestone < 100 {
            let label = labels(state.kind)
                .get(state.phase)
                .copied()
                .unwrap_or_else(|| labels(state.kind).first().copied().unwrap_or("Working"));
            eprintln!(
                "[{}/5] {:<24} {:>3}%",
                state.phase + 1,
                label,
                state.milestone
            );
            state.milestone += 25;
        }
    }
}

pub(crate) struct ProgressGuard;

impl ProgressGuard {
    pub(crate) fn set_identity(&self, name: &str, version: &str, kind: Kind) {
        with_state((), |state| {
            if state.active {
                state.name = name.to_string();
                state.version = version.to_string();
                state.kind = kind;
            }
        });
    }

    pub(crate) fn finish(&self) {
        with_state((), |state| {
            if !state.enabled || !state.active || state.done {
                return;
            }
            finish_phases(state);
        });
    }

    pub(crate) fn success(&self, name: &str, version: &str) {
        with_state((), |state| {
            if !state.enabled || !state.active {
                return;
            }
            if state.phase < 5 {
                finish_phases(state);
            }
            state.active = false;
            state.done = true;
            crate::say!("");
            crate::say!("Installation successful");
            crate::say!("{} {} is now active.", name, version);
        });
    }
}

impl Drop for ProgressGuard {
    fn drop(&mut self) {
        with_state((), |state| {
            if !state.enabled || !state.active || state.done {
                return;
            }
            if state.phase >= 5 {
                state.active = false;
                state.done = true;
                return;
            }
            print_header(state);
            if state.tty {
                eprint!("\r\x1b[2K");
            }
            let label = labels(state.kind)
                .get(state.phase)
                .copied()
                .unwrap_or_else(|| labels(state.kind).first().copied().unwrap_or("Working"));
            eprintln!("[{}/5] {:<24} failed", state.phase + 1, label);
            flush();
            state.active = false;
            state.done = true;
        });
    }
}

fn start_with_kind(name: &str, version: &str, user_scope: bool, kind: Kind) -> ProgressGuard {
    let enabled = !util::is_quiet();
    let state = State {
        enabled,
        tty: enabled && is_tty(),
        active: enabled,
        done: false,
        header_printed: false,
        name: name.to_string(),
        version: version.to_string(),
        scope: if user_scope {
            "user scope"
        } else {
            "system scope"
        },
        kind,
        phase: 0,
        fraction: None,
        milestone: 25,
        spin: 0,
        line_drawn: false,
        store_flow: false,
    };
    if let Ok(mut guard) = STATE.lock() {
        *guard = Some(state);
    }
    ProgressGuard
}

pub(crate) fn start(name: &str, version: &str, user_scope: bool) -> ProgressGuard {
    start_with_kind(name, version, user_scope, Kind::Prebuilt)
}

// Bundle feature is disabled until complete: keep for later reuse.
#[allow(dead_code)]
pub(crate) fn start_bundle(
    name: &str,
    version: &str,
    user_scope: bool,
    import: bool,
) -> ProgressGuard {
    let kind = if import {
        Kind::BundleImport
    } else {
        Kind::BundleExport
    };
    start_with_kind(name, version, user_scope, kind)
}

pub(crate) fn identity_from_path(target: &str) -> (String, String) {
    const SUFFIXES: [&str; 9] = [
        ".tar.gz", ".tar.xz", ".tar.zst", ".tar.bz2", ".tgz", ".tbz2", ".zip", ".deb", ".tar",
    ];
    let name = Path::new(target)
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| target.to_string());
    let stem = SUFFIXES
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .unwrap_or(name.as_str());
    let mut parts: Vec<&str> = stem.split(['-', '_']).collect();
    if parts.len() >= 3 {
        let arch = parts.last().copied().unwrap_or("");
        if matches!(
            arch,
            "x86_64"
                | "amd64"
                | "aarch64"
                | "arm64"
                | "i686"
                | "x86"
                | "armv7"
                | "armhf"
                | "riscv64"
        ) {
            parts.pop();
        }
    }
    if parts.len() >= 2 {
        let maybe_version = parts.last().copied().unwrap_or("");
        if maybe_version
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_digit())
        {
            let version = parts.pop().unwrap_or("").to_string();
            return (parts.join("-"), version);
        }
    }
    (stem.to_string(), String::new())
}

pub(crate) fn active() -> bool {
    with_state(false, |state| state.active)
}

pub(crate) fn set_store_flow(flag: bool) {
    with_state((), |state| state.store_flow = flag);
}

pub(crate) fn store_flow_active() -> bool {
    with_state(false, |state| state.active && state.store_flow)
}

pub(crate) fn enter_phase(index: usize) {
    with_state((), |state| {
        if !state.enabled || !state.active || state.done || index >= 5 || index < state.phase {
            return;
        }
        if index == state.phase {
            print_header(state);
            return;
        }
        while state.phase < index {
            finish_phase(state);
            state.phase += 1;
            state.fraction = None;
            state.milestone = 25;
        }
        state.phase = index;
        state.fraction = None;
        state.milestone = 25;
        draw_active(state);
    });
}

pub(crate) fn set_fraction(done: u64, total: u64) {
    with_state((), |state| apply_fraction(state, done, total));
}

pub(crate) fn set_steps(total: usize) {
    if total > 0 {
        set_fraction(0, total as u64);
    }
}

pub(crate) fn advance_step() {
    with_state((), |state| {
        if let Some((done, total)) = state.fraction {
            apply_fraction(state, done + 1, total);
        }
    });
}

pub(crate) fn tick() {
    with_state((), |state| {
        if !state.enabled || !state.active || state.done {
            return;
        }
        if state.fraction.is_none() {
            state.spin = state.spin.wrapping_add(1);
            if state.tty {
                draw_active(state);
            }
        }
    });
}

pub(crate) fn pause_for_output() {
    with_state((), |state| {
        if state.enabled && state.tty && state.active && state.line_drawn {
            eprint!("\r\x1b[2K");
            flush();
            state.line_drawn = false;
        }
    });
}
