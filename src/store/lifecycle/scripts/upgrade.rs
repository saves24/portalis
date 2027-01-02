//! Upgrade lifecycle transition script helper.

use super::*;

pub(crate) fn run_old_upgrade_lifecycle(
    paths: &crate::paths::Paths,
    lifecycle: &PackageLifecycle,
    old_root: &Path,
    new_version: &str,
) -> Result<()> {
    if !prepare_lifecycle(paths, lifecycle, "upgrade old-version")? {
        return Ok(());
    }
    let mut sandbox = Sandbox::new(paths, old_root, &lifecycle.name, &[], lifecycle.format, &[])?;
    let started = Instant::now();
    match lifecycle.format {
        PackageFormat::Deb => {
            sandbox.set_debconf(&lifecycle.name, lifecycle.templates.as_deref());
            if let Some(script) = lifecycle.script("prerm") {
                sandbox.run_script(
                    script,
                    &["upgrade".to_string(), new_version.to_string()],
                    None,
                )?;
            }
            if let Some(script) = lifecycle.script("postrm") {
                sandbox.run_script(
                    script,
                    &["upgrade".to_string(), new_version.to_string()],
                    None,
                )?;
            }
        }
        PackageFormat::Rpm => {
            let arg = vec!["1".to_string()];
            for name in ["preun", "postun"] {
                if let Some(script) = lifecycle.script(name) {
                    sandbox.run_script(script, &arg, None)?;
                }
            }
        }
        PackageFormat::Arch => {}
    }
    crate::say!(
        "lifecycle  old {} {} {} upgrade {}ms",
        format_name(lifecycle.format),
        lifecycle.name,
        lifecycle.version,
        started.elapsed().as_millis()
    );
    Ok(())
}
