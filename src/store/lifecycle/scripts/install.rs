//! Install-phase lifecycle execution.

use super::*;

pub(crate) fn execute_install(
    paths: &crate::paths::Paths,
    plan: &mut crate::store::plan::StorePlan,
    stage_root: &Path,
    mode: &LifecycleMode,
) -> Result<()> {
    let Some(lifecycle) = plan.package_lifecycle.first().cloned() else {
        let closed = crate::archive::close_absolute_links_at(stage_root, &paths.target_root())?;
        if closed > 0 {
            reconcile_plan(plan, stage_root)?;
        }
        if !paths.is_user() {
            crate::store::root::restore_privilege_modes(plan, stage_root)?;
        }
        return Ok(());
    };
    if !prepare_lifecycle(paths, &lifecycle, "install")? {
        let closed = crate::archive::close_absolute_links_at(stage_root, &paths.target_root())?;
        if closed > 0 {
            reconcile_plan(plan, stage_root)?;
        }
        if !paths.is_user() {
            crate::store::root::restore_privilege_modes(plan, stage_root)?;
        }
        return Ok(());
    }
    let env_started = Instant::now();
    let command_links = command_compat_links(plan);
    let host_dependencies: Vec<String> = plan
        .metadata
        .depends
        .iter()
        .flat_map(|dependency| {
            dependency
                .alternatives
                .iter()
                .map(|alternative| alternative.package.clone())
        })
        .collect();
    let mut sandbox = Sandbox::new(
        paths,
        stage_root,
        &lifecycle.name,
        &command_links,
        lifecycle.format,
        &host_dependencies,
    )?;
    let env_ms = env_started.elapsed().as_millis();
    let scripts_started = Instant::now();
    let (operation, old_version) = match mode {
        LifecycleMode::Install => (Operation::Install, None),
        LifecycleMode::Upgrade { old_version } => (Operation::Upgrade, Some(old_version.as_str())),
    };
    run_format_lifecycle(
        &mut sandbox,
        &lifecycle,
        operation,
        old_version,
        &mut |message| crate::say!("{message}"),
    )?;
    let script_elapsed = scripts_started.elapsed().as_millis();
    sandbox.cleanup_temporary_links();
    remove_dpkg_tmp_artifacts(stage_root)?;
    crate::archive::close_absolute_links_at(stage_root, &paths.target_root())?;
    align_stage_var_dirs(paths, plan, stage_root)?;
    let files_started = Instant::now();
    reconcile_plan(plan, stage_root)?;
    if !paths.is_user() {
        crate::store::root::restore_privilege_modes(plan, stage_root)?;
    }
    let files_ms = files_started.elapsed().as_millis();
    crate::say!(
        "lifecycle  {} {} {} {} {}ms env={}ms scripts={}ms triggers={}ms files={}ms",
        format_name(lifecycle.format),
        lifecycle.name,
        lifecycle.version,
        match operation {
            Operation::Install => "install",
            Operation::Upgrade => "upgrade",
            Operation::Remove => "remove",
        },
        env_ms + script_elapsed + files_ms,
        env_ms,
        script_elapsed.saturating_sub(sandbox.trigger_ms),
        sandbox.trigger_ms,
        files_ms
    );
    Ok(())
}

fn remove_dpkg_tmp_artifacts(root: &Path) -> Result<()> {
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() {
            remove_dpkg_tmp_artifacts(&path)?;
        } else if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".dpkg-tmp"))
        {
            std::fs::remove_file(&path)?;
        }
    }
    Ok(())
}
