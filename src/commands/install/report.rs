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
        let actual = paths.under_path(std::path::Path::new(entry));
        say!("entry     {}", actual.display());
    }
    if installed.reinstalled {
        say!("reinstall same store");
    }
    let runtime_reasons = crate::store::runtime_status::unavailable_reasons(paths, &installed.plan);
    if !runtime_reasons.is_empty() {
        say!("runtime   unavailable: {}", runtime_reasons.join("; "));
    }
}

pub(super) fn report_same_version_new_store(
    installed: &crate::store::install::Installed,
    same_version: bool,
) {
    if same_version && !installed.reinstalled {
        say!(
            "note      same version produced a new store {}",
            crate::store::layout::selector(&installed.plan.metadata.name, &installed.id)
        );
    }
}
