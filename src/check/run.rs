use anyhow::{bail, Result};

use crate::build::BuildOutcome;
use crate::paths::Paths;
use crate::recipe::Recipe;

/// Reports whether the recipe and manifest ask for a check.
fn check_plan(recipe: &Recipe, outcome: &BuildOutcome) -> Result<Option<bool>> {
    let required = outcome
        .manifest
        .check_required
        .unwrap_or(recipe.check.required);
    let Some(_command) = outcome
        .manifest
        .check_command
        .as_deref()
        .or(recipe.check.command.as_deref())
    else {
        if required {
            bail!(
                "check for {} {} is required, but no check command is set",
                recipe.package.name,
                recipe.package.version
            );
        }
        return Ok(None);
    };
    Ok(Some(required))
}

/// Reports that a recipe check cannot run without a rootfs.
pub fn run(
    recipe: &Recipe,
    outcome: &BuildOutcome,
    _paths: &Paths,
    _dependencies: &[std::path::PathBuf],
) -> Result<()> {
    let Some(required) = check_plan(recipe, outcome)? else {
        return Ok(());
    };
    if required {
        bail!(
            "check for {} {} is required, but checks are not available in this build",
            recipe.package.name,
            recipe.package.version
        );
    }
    crate::util::warn(format_args!(
        "check skipped for {} {}: checks are not available in this build",
        recipe.package.name, recipe.package.version
    ));
    Ok(())
}
