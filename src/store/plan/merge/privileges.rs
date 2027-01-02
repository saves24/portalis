//! Store plan privilege normalization.

use anyhow::Result;

use super::super::StorePlan;

impl StorePlan {
    /// Records declared setuid/setgid metadata and keeps the host-visible
    /// store tree free of directly executable privilege bits.
    pub(crate) fn normalize_privileges(&mut self) -> Result<()> {
        let mut preserved: Vec<(String, Option<String>, u32, u32)> = Vec::new();
        for entry in &mut self.entries {
            if entry.mode & 0o6000 == 0 {
                continue;
            }
            let original = entry.mode;
            entry.mode &= !0o6000;
            if entry.original_mode.is_none() {
                entry.original_mode = Some(original);
            }
            preserved.push((
                entry.target.clone(),
                entry.package.clone(),
                original,
                entry.mode,
            ));
        }
        if !preserved.is_empty() {
            let names: Vec<String> = preserved
                .iter()
                .take(5)
                .map(|(target, package, original, effective)| {
                    format!(
                        "{} ({:o}->{:o}, {})",
                        target,
                        original,
                        effective,
                        package.as_deref().unwrap_or("unknown")
                    )
                })
                .collect();
            let suffix = if preserved.len() > 5 {
                format!(", +{}", preserved.len() - 5)
            } else {
                String::new()
            };
            crate::util::warn(format_args!(
                "preserved setuid/setgid metadata for {} store entr{}: {}{}; recorded in the store manifest and restored for system-scope store files",
                preserved.len(),
                if preserved.len() == 1 { "y" } else { "ies" },
                names.join(", "),
                suffix
            ));
        }
        Ok(())
    }
}
