//! Read-only runtime integrity inspection for portalisd.
//!
//! The CLI has its own runtime selection code; this module only reports what
//! the daemon can see without executing an untrusted candidate.

use crate::paths::Paths;
use crate::portalisd::protocol::RuntimeStatus;
use crate::runtime::backend;

pub fn inspect(paths: &Paths) -> RuntimeStatus {
    if paths.is_user() {
        return inspect_user(paths);
    }
    let pstratum = paths.pstratum();
    match std::fs::symlink_metadata(&pstratum) {
        Ok(metadata) => {
            let path = pstratum.to_string_lossy().to_string();
            if let Err(error) = backend::validate_pstratum(&pstratum, &metadata, true) {
                return RuntimeStatus {
                    backend: "pstratum".into(),
                    path,
                    version: backend::pstratum_marker_version(paths),
                    ok: false,
                    problem: Some(format!("{error:#}")),
                };
            }
            let version = backend::pstratum_marker_version(paths);
            match backend::read_pstratum_marker(paths) {
                Some((_marker_version, digest)) => {
                    if let Err(error) = backend::validate_pstratum_integrity(&pstratum, &digest) {
                        return RuntimeStatus {
                            backend: "pstratum".into(),
                            path,
                            version,
                            ok: false,
                            problem: Some(format!("{error:#}")),
                        };
                    }
                }
                None => {
                    let problem = if paths.pstratum_version().exists() {
                        "pstratum version marker is invalid"
                    } else {
                        "pstratum version marker is missing"
                    };
                    return RuntimeStatus {
                        backend: "pstratum".into(),
                        path,
                        version,
                        ok: false,
                        problem: Some(problem.into()),
                    };
                }
            }
            return RuntimeStatus {
                backend: "pstratum".into(),
                path,
                version,
                ok: true,
                problem: None,
            };
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return RuntimeStatus {
                backend: "pstratum".into(),
                path: pstratum.to_string_lossy().to_string(),
                version: None,
                ok: false,
                problem: Some(format!("cannot inspect pstratum: {error}")),
            };
        }
    }
    RuntimeStatus {
        backend: "none".into(),
        path: pstratum.to_string_lossy().to_string(),
        version: None,
        ok: false,
        problem: Some("pstratum is missing".into()),
    }
}

fn inspect_user(paths: &Paths) -> RuntimeStatus {
    let pstratum = paths.pstratum();
    match crate::runtime::backend::status_for(paths) {
        Ok(Some(selection)) => RuntimeStatus {
            backend: "pstratum".into(),
            path: selection.path.to_string_lossy().to_string(),
            version: selection.version,
            ok: true,
            problem: None,
        },
        Ok(None) => RuntimeStatus {
            backend: "none".into(),
            path: pstratum.to_string_lossy().to_string(),
            version: None,
            ok: false,
            problem: Some("pstratum is missing".into()),
        },
        Err(error) => RuntimeStatus {
            backend: "pstratum".into(),
            path: pstratum.to_string_lossy().to_string(),
            version: None,
            ok: false,
            problem: Some(format!("{error:#}")),
        },
    }
}
