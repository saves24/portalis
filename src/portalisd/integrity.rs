//! Read-only integrity checks for portalisd stores.

use crate::paths::Paths;
use anyhow::Result;

/// Returns human-readable integrity problems for installed stores and
/// Profiles. A broken profile never hides store findings.
pub fn problems(paths: &Paths) -> Result<Vec<String>> {
    let mut problems = crate::store::verify::inspect(paths)?;
    problems.extend(crate::profile::integrity_problems(paths));
    Ok(problems)
}

/// Integrity findings split into actual failures and status-only observations.
#[derive(Debug, Clone, Default)]
pub struct IntegrityFindings {
    pub failures: Vec<String>,
    pub unverified: Vec<String>,
    pub manifest_missing: Vec<String>,
}

impl IntegrityFindings {
    pub fn messages(&self) -> Vec<String> {
        let mut all = self.failures.clone();
        all.extend(self.unverified.iter().cloned());
        all.extend(self.manifest_missing.iter().cloned());
        all
    }

    pub fn has_failures(&self) -> bool {
        !self.failures.is_empty()
    }
}

pub fn findings(paths: &Paths) -> Result<IntegrityFindings> {
    let mut report = IntegrityFindings::default();
    for message in crate::store::verify::inspect_cached(paths)? {
        if message.starts_with("unverified:") {
            report.unverified.push(message);
        } else if message.starts_with("manifest-missing:") {
            report.manifest_missing.push(message);
        } else {
            report.failures.push(message);
        }
    }
    Ok(report)
}

/// Only definite tampering, missing files or broken manifest/live-link state.
pub fn failures(paths: &Paths) -> Result<Vec<String>> {
    Ok(findings(paths)?.failures)
}
