use super::*;

pub(super) fn warn_deb_compatibility(derived: &crate::derive::Derived) {
    if derived.deb_maintainer_scripts.is_empty() {
        return;
    }
    let package = &derived.recipe.package;
    crate::util::warn(format_args!(
        "Debian maintainer scripts for {} {} are present but are not executed: {}",
        package.name,
        package.version,
        derived.deb_maintainer_scripts.join(", ")
    ));
}

pub(super) fn report_store(paths: &Paths, installed: &crate::store::install::Installed) {
    say!(
        "store {}",
        crate::store::layout::selector(&installed.plan.metadata.name, &installed.id)
    );
    say!(
        "package   {} {}",
        installed.plan.metadata.name,
        installed.plan.metadata.version
    );
    say!(
        "root      {}",
        crate::store::layout::root(paths, &installed.id).display()
    );
    if let Some(entry) = &installed.entry {
        say!("entry     {}", crate::store::layout::printable(entry));
    }
    if let Ok(manifest) = crate::store::layout::read_manifest(paths, &installed.id) {
        let integrated_services: Vec<String> = manifest
            .host_integration
            .iter()
            .filter_map(|entry| {
                entry
                    .path
                    .strip_prefix("/usr/local/lib/systemd/system/")
                    .map(str::to_string)
            })
            .collect();
        if !integrated_services.is_empty() {
            say!("services  integrated: {}", integrated_services.join(", "));
        }
        for (prefix, label) in [
            ("/usr/local/lib/sysusers.d/", "sysusers  integrated"),
            ("/usr/local/lib/tmpfiles.d/", "tmpfiles  integrated"),
        ] {
            let names: Vec<&str> = manifest
                .host_integration
                .iter()
                .filter_map(|entry| entry.path.strip_prefix(prefix))
                .collect();
            if !names.is_empty() {
                say!("{label}: {}", names.join(", "));
            }
        }
        let pending = crate::store::host_integration::pending_integration(&manifest);
        if !pending.is_empty() {
            say!("host integration pending: {}", pending.join(", "));
            say!("         store body is installed; host-side integration is not complete");
        }
    }
    let runtime_reasons = crate::store::runtime_status::unavailable_reasons(paths, &installed.plan);
    if !runtime_reasons.is_empty() {
        say!("runtime   unavailable: {}", runtime_reasons.join("; "));
    }
}
