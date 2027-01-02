//! Reads package metadata from a `.deb` control file.

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::path::Path;

use super::depends::parse_depends;
use super::plan::PackageMetadata;

pub(crate) fn is_deb(archive: &Path) -> bool {
    read_metadata(archive).is_ok()
}

pub(crate) fn install(
    paths: &crate::paths::Paths,
    archive: &Path,
    archive_sha256: &str,
    host: &dyn super::host::HostIndex,
    mode: &super::lifecycle::LifecycleMode,
    _lock: &crate::util::WriteLock,
) -> Result<super::install::Installed> {
    let input = crate::distro::copy_package(archive, "package.deb")?;
    let archive = input.archive.as_path();
    crate::util::set_limits(crate::util::default_limits(&paths.state_dir()));
    let archive_sha256 = archive_sha256.to_string();
    let metadata = read_metadata(archive)?;
    if let Some(installed) = super::install::reuse_same_version_store(
        paths,
        &metadata.name,
        &metadata.version,
        &archive_sha256,
        _lock,
    )? {
        return Ok(installed);
    }
    super::install::preflight_native_dependencies(&metadata, super::PackageFormat::Deb, host)?;
    let staging = super::install::staging_setup(paths)?;
    let mut plan = super::build::build(
        paths,
        archive,
        host,
        &staging.path().join("root"),
        paths.is_user(),
    )?;
    if crate::progress::store_flow_active() {
        crate::progress::enter_phase(2);
    }
    let lifecycle = super::lifecycle::inspect_debian(archive, &metadata.name, &metadata.version)?;
    if crate::progress::store_flow_active() {
        crate::progress::enter_phase(3);
    }
    let cross_format = super::lifecycle::lifecycle_is_cross_format(lifecycle.format);
    plan.package_lifecycle = vec![lifecycle];
    if cross_format {
        super::lifecycle::validate_cross_format_lifecycle(paths, &plan)?;
    }
    super::install::finalize(paths, &staging, archive_sha256, plan, mode, _lock)
}

pub(crate) fn read_metadata(archive: &Path) -> Result<PackageMetadata> {
    let work = tempfile::tempdir().with_context(|| "creating a control-file directory")?;
    let text = crate::distro::deb::control_text(archive, work.path())?
        .ok_or_else(|| anyhow::anyhow!("{} holds no control archive", archive.display()))?;
    metadata_from_control(&text)
}

pub(crate) fn metadata_from_control(text: &str) -> Result<PackageMetadata> {
    let fields = parse_control(text)?;
    let name = fields
        .get("Package")
        .ok_or_else(|| anyhow::anyhow!("the control file has no Package field"))?;
    let version = fields
        .get("Version")
        .ok_or_else(|| anyhow::anyhow!("the control file has no Version field"))?;
    if crate::recipe::PackageName::parse(name).is_err() {
        bail!("the control file has an invalid Package field: {name:?}");
    }
    if version.is_empty()
        || version.contains('/')
        || version.contains('\\')
        || version.contains("..")
        || version.chars().any(char::is_control)
    {
        bail!("the control file has an invalid Version field");
    }
    let mut depends = Vec::new();
    for field in ["Pre-Depends", "Depends"] {
        if let Some(value) = fields.get(field) {
            depends.extend(parse_depends(value).with_context(|| format!("parsing {field}"))?);
        }
    }
    let mut provides = Vec::new();
    if let Some(value) = fields.get("Provides") {
        for dependency in parse_depends(value).with_context(|| "parsing Provides")? {
            for alternative in dependency.alternatives {
                provides.push(alternative.package);
            }
        }
    }
    Ok(PackageMetadata {
        name: name.clone(),
        version: version.clone(),
        depends,
        provides,
    })
}

fn parse_control(text: &str) -> Result<BTreeMap<String, String>> {
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.starts_with(' ') || line.starts_with('\t') {
            let Some(name) = current.as_ref() else {
                bail!("a control continuation line has no field");
            };
            let value = fields
                .get_mut(name)
                .ok_or_else(|| anyhow::anyhow!("the control field {name} disappeared"))?;
            value.push(' ');
            value.push_str(line.trim());
            continue;
        }
        current = None;
        if line.trim().is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            bail!("invalid control line: {line:?}");
        };
        let name = name.trim().to_string();
        if fields.contains_key(&name) {
            bail!("duplicate control field: {name}");
        }
        fields.insert(name.clone(), value.trim().to_string());
        current = Some(name);
    }
    Ok(fields)
}

pub(crate) fn extract_payload(archive: &Path, destination: &Path) -> Result<PackageMetadata> {
    let metadata = read_metadata(archive)?;
    let work = tempfile::tempdir().with_context(|| "creating a Debian payload directory")?;
    let Some(payload) = crate::distro::deb::data_member(archive, work.path())? else {
        bail!("{} has no data archive", archive.display());
    };
    crate::distro::deb::extract_member(&payload, destination)?;
    Ok(metadata)
}

pub(crate) fn provides(archive: &Path) -> Result<Vec<super::depends::Dependency>> {
    let work = tempfile::tempdir().with_context(|| "creating a control-file directory")?;
    let Some(text) = crate::distro::deb::control_text(archive, work.path())? else {
        return Ok(Vec::new());
    };
    let fields = parse_control(&text)?;
    match fields.get("Provides") {
        Some(value) => parse_depends(value).with_context(|| "parsing Provides"),
        None => Ok(Vec::new()),
    }
}

