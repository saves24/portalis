//! Host toolchain and interpreter discovery helpers.

use anyhow::Result;
use std::path::{Path, PathBuf};

pub(crate) fn host_multiarch() -> Option<String> {
    let candidate = match std::env::consts::ARCH {
        "x86_64" => "x86_64-linux-gnu",
        "aarch64" => "aarch64-linux-gnu",
        "arm" => "arm-linux-gnueabihf",
        _ => return None,
    };
    if Path::new(&format!("/lib/{candidate}")).is_dir()
        || Path::new(&format!("/usr/lib/{candidate}")).is_dir()
    {
        return Some(candidate.to_string());
    }
    None
}

pub(crate) fn host_perl_directories() -> Vec<(String, String)> {
    let mut dirs = Vec::new();
    if Path::new("/usr/share/perl").is_dir() {
        dirs.push((
            "/usr/share/perl".to_string(),
            "/host-tools/share/perl".to_string(),
        ));
    }
    if Path::new("/usr/share/perl5").is_dir() {
        dirs.push((
            "/usr/share/perl5".to_string(),
            "/host-tools/share/perl5".to_string(),
        ));
    }
    if let Some(multiarch) = host_multiarch() {
        for component in ["perl-base", "perl5", "perl"] {
            let host = format!("/usr/lib/{multiarch}/{component}");
            if Path::new(&host).is_dir() {
                dirs.push((host, format!("/host-tools/lib/{multiarch}/{component}")));
            }
        }
    }
    dirs
}

pub(crate) fn multiarch_dirs() -> Vec<&'static str> {
    let mut dirs = Vec::new();
    match std::env::consts::ARCH {
        "x86_64" => dirs.push("x86_64-linux-gnu"),
        "aarch64" => dirs.push("aarch64-linux-gnu"),
        "arm" => dirs.push("arm-linux-gnueabihf"),
        _ => {}
    }
    dirs
}

pub(crate) struct HostLoader {
    pub(crate) source: PathBuf,
    pub(crate) target: String,
}

pub(crate) fn host_loader(multiarch: &[&str]) -> Option<HostLoader> {
    let mut candidates: Vec<(PathBuf, String)> = Vec::new();
    for arch in multiarch {
        let name = match *arch {
            "x86_64-linux-gnu" => "ld-linux-x86-64.so.2",
            "aarch64-linux-gnu" => "ld-linux-aarch64.so.1",
            "arm-linux-gnueabihf" => "ld-linux-armhf.so.3",
            _ => continue,
        };
        let direct = PathBuf::from(format!("/lib/{name}"));
        let libdir = PathBuf::from(format!("/usr/lib/{arch}/{name}"));
        let source = if direct.exists() {
            direct.canonicalize().ok()?
        } else if libdir.exists() {
            libdir.canonicalize().ok()?
        } else {
            continue;
        };
        let target = if Path::new("/lib64").exists() && *arch == "x86_64-linux-gnu" {
            format!("/lib64/{name}")
        } else {
            format!("/lib/{name}")
        };
        candidates.push((source, target));
    }
    candidates
        .into_iter()
        .next()
        .map(|(source, target)| HostLoader { source, target })
}

pub(crate) fn interpreter_path(interpreter: Option<&str>) -> Result<String> {
    let Some(line) = interpreter else {
        return Ok("/host-tools/bin/sh".to_string());
    };
    let line = line.trim();
    let line = line.strip_prefix("#!").unwrap_or(line);
    let mut words = line.split_whitespace();
    let Some(first) = words.next() else {
        return Ok("/host-tools/bin/sh".to_string());
    };
    let program = if first == "/usr/bin/env" {
        words.find(|word| !word.starts_with('-')).unwrap_or("sh")
    } else {
        first
    };
    match program {
        "sh" | "/bin/sh" | "/usr/bin/sh" | "dash" | "/bin/dash" | "/usr/bin/dash" => {
            Ok("/host-tools/bin/sh".to_string())
        }
        "bash" | "/bin/bash" | "/usr/bin/bash" => Ok("/host-tools/bin/bash".to_string()),
        other => {
            let name = Path::new(other)
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or(other);
            if Path::new(&format!("/usr/bin/{name}")).is_file()
                || Path::new(&format!("/usr/sbin/{name}")).is_file()
            {
                Ok(format!("/host-tools/bin/{name}"))
            } else {
                crate::util::warn(format_args!(
                    "package script interpreter {other} is not available; falling back to /host-tools/bin/sh"
                ));
                Ok("/host-tools/bin/sh".to_string())
            }
        }
    }
}
