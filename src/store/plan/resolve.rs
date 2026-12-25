use super::{MissingDependency, PackageMetadata, Resolution};
use crate::store::depends::{applies_to, Dependency};
use crate::store::host::{HostIndex, HostPackage};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn resolve(root: &PackageMetadata, host: &dyn HostIndex) -> Result<Resolution> {
    let mut state = State::default();
    let architecture = host.architecture()?;
    let profiles = host.build_profiles()?;
    prefetch_dependencies(host, &root.depends);
    for dependency in &root.depends {
        state.visit_group(dependency, &root.name, host, &architecture, &profiles)?;
    }
    Ok(Resolution {
        packages: state.packages.into_values().collect(),
        missing: state.missing,
    })
}

fn prefetch_dependencies(host: &dyn HostIndex, dependencies: &[Dependency]) {
    let names: Vec<String> = dependencies
        .iter()
        .flat_map(|dependency| dependency.alternatives.iter())
        .map(|alternative| alternative.package.clone())
        .collect();
    host.prefetch(&names);
}

#[derive(Default)]
pub(super) struct State {
    packages: BTreeMap<String, HostPackage>,
    seen: BTreeSet<String>,
    missing: Vec<MissingDependency>,
}

impl State {
    fn visit_group(
        &mut self,
        dependency: &Dependency,
        required_by: &str,
        host: &dyn HostIndex,
        architecture: &str,
        profiles: &BTreeSet<String>,
    ) -> Result<()> {
        let applicable: Vec<_> = dependency
            .alternatives
            .iter()
            .filter(|alternative| applies_to(alternative, architecture, profiles))
            .collect();
        if applicable.is_empty() {
            return Ok(());
        }
        let mut selected = None;
        for alternative in &applicable {
            if let Some(package) =
                host.package(&alternative.package, alternative.constraint.as_ref())?
            {
                selected = Some(package);
                break;
            }
        }
        let Some(package) = selected else {
            let package = dependency
                .alternatives
                .iter()
                .filter(|alternative| applies_to(alternative, architecture, profiles))
                .map(|alternative| alternative.package.as_str())
                .collect::<Vec<_>>()
                .join(" | ");
            self.missing.push(MissingDependency {
                required_by: required_by.to_string(),
                package,
            });
            return Ok(());
        };
        self.visit_package(package, host, architecture, profiles)
    }

    fn visit_package(
        &mut self,
        package: HostPackage,
        host: &dyn HostIndex,
        architecture: &str,
        profiles: &BTreeSet<String>,
    ) -> Result<()> {
        if !self.seen.insert(package.name.clone()) {
            return Ok(());
        }
        let name = package.name.clone();
        let dependencies = package.depends.clone();
        prefetch_dependencies(host, &dependencies);
        self.packages.insert(name.clone(), package);
        for dependency in dependencies {
            self.visit_group(&dependency, &name, host, architecture, profiles)?;
        }
        Ok(())
    }
}
