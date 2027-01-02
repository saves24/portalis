//! Remove-phase lifecycle script execution.

use super::*;

pub(crate) fn run_remove_lifecycle(
    paths: &crate::paths::Paths,
    lifecycle: &PackageLifecycle,
    stage_root: &Path,
) -> Result<()> {
    if !prepare_lifecycle(paths, lifecycle, "remove")? {
        return Ok(());
    }
    let mut sandbox = Sandbox::new(
        paths,
        stage_root,
        &lifecycle.name,
        &[],
        lifecycle.format,
        &[],
    )?;
    let started = Instant::now();
    match lifecycle.format {
        PackageFormat::Deb => {
            sandbox.set_debconf(&lifecycle.name, lifecycle.templates.as_deref());
        }
        PackageFormat::Rpm | PackageFormat::Arch => {}
    }
    run_format_lifecycle(
        &mut sandbox,
        lifecycle,
        Operation::Remove,
        None,
        &mut |message| {
            crate::say!("{message}");
        },
    )?;
    crate::say!(
        "lifecycle  {} {} {} remove {}ms",
        format_name(lifecycle.format),
        lifecycle.name,
        lifecycle.version,
        started.elapsed().as_millis()
    );
    Ok(())
}
