use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use super::super::host::replay_account_line;
use super::super::ownership::apply_recorded_ownership;
use super::super::sandbox::Sandbox;

impl Sandbox {
    /// Clears the side-effect log before a script starts so records never
    /// carry over from an earlier script invocation.
    pub(crate) fn reset_intercept_log(&self) {
        let path = self.runlog.join("intercept.log");
        if let Err(error) = Self::truncate_intercept_log(&path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                crate::util::warn(format_args!(
                    "clearing lifecycle intercept log {} failed: {error}",
                    path.display()
                ));
            }
        }
    }

    /// Consumes the host side effects recorded during one script invocation.
    /// Service requests are reported, account and ownership changes are
    /// replayed best-effort, and the log is truncated afterwards. Failures
    /// only warn so the installation can continue.
    pub(crate) fn drain_intercept_log(&self) {
        let path = self.runlog.join("intercept.log");
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                crate::util::warn(format_args!(
                    "reading lifecycle intercept log {} failed: {error}; skipping host side effects",
                    path.display()
                ));
                return;
            }
        };
        if let Err(error) = Self::truncate_intercept_log(&path) {
            crate::util::warn(format_args!(
                "clearing lifecycle intercept log {} failed: {error}",
                path.display()
            ));
        }
        let mut ownership_lines = Vec::new();
        let mut capability_lines: Vec<&str> = Vec::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("service\t") {
                let (name, args) = rest.split_once('\t').unwrap_or((rest, ""));
                let entry = if args.is_empty() {
                    name.to_string()
                } else {
                    format!("{name} {args}")
                };
                crate::util::warn(format_args!("service request intercepted: {entry}"));
            } else if line.starts_with("account\t") {
                replay_account_line(line);
            } else if line.starts_with("ownership\t") {
                ownership_lines.push(line);
            } else if line.starts_with("capability\t") {
                capability_lines.push(line);
            } else if !line.trim().is_empty() {
                crate::util::warn(format_args!(
                    "unknown lifecycle intercept log line {line:?}; skipping"
                ));
            }
        }
        apply_recorded_ownership(&self.stage_root, &ownership_lines);
        apply_recorded_capabilities(&self.stage_root, &capability_lines);
    }

    fn truncate_intercept_log(path: &Path) -> std::io::Result<()> {
        fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        Ok(())
    }
}

fn apply_recorded_capabilities(stage_root: &Path, lines: &[&str]) {
    for line in lines {
        let mut parts = line.splitn(3, '\t');
        let kind = parts.next().unwrap_or("");
        let cap = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        if kind != "capability"
            || cap.is_empty()
            || !target.starts_with('/')
            || target.chars().any(char::is_control)
        {
            crate::util::warn(format_args!(
                "invalid lifecycle capability log line {line:?}; skipping"
            ));
            continue;
        }
        if target.split('/').any(|part| part == "..") {
            crate::util::warn(format_args!(
                "capability target {target} contains parent components; skipping"
            ));
            continue;
        }
        let relative = target.trim_start_matches('/');
        let mut path = stage_root.join(relative);
        if matches!(target.split('/').nth(1), Some("bin" | "sbin" | "lib"))
            && fs::symlink_metadata(&path).is_err()
        {
            let usr_path = stage_root.join("usr").join(relative);
            if fs::symlink_metadata(&usr_path).is_ok() {
                path = usr_path;
            }
        }
        if fs::symlink_metadata(&path).is_err() {
            crate::util::warn(format_args!(
                "capability target {target} is missing from the stage; skipping"
            ));
            continue;
        }
        let Some(setcap) = crate::util::trusted_program("setcap") else {
            crate::util::warn(format_args!(
                "setcap is unavailable; cannot apply capability {cap} to {target}"
            ));
            continue;
        };
        match std::process::Command::new(setcap)
            .args([cap, &path.to_string_lossy()])
            .status()
        {
            Ok(status) if status.success() => {}
            Ok(status) => {
                crate::util::warn(format_args!("setcap {cap} {target} failed with {status}"))
            }
            Err(error) => {
                crate::util::warn(format_args!("running setcap for {target} failed: {error}"))
            }
        }
    }
}
