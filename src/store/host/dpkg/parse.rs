//! Dpkg dependency output parsing.

use anyhow::{Context, Result};

use crate::store::depends::{parse_depends, Dependency};

pub(crate) fn dependencies_from_output(output: &str) -> Result<Vec<Dependency>> {
    let line = output.trim_end();
    let (pre_depends, depends) = line.split_once('\t').unwrap_or((line, ""));
    let mut dependencies = Vec::new();
    for (field, value) in [("Pre-Depends", pre_depends), ("Depends", depends)] {
        if !value.trim().is_empty() {
            dependencies.extend(parse_depends(value).with_context(|| format!("parsing {field}"))?);
        }
    }
    Ok(dependencies)
}
