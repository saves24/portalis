//! RPM scriptlet, trigger and interpreter metadata parsing.

use super::super::dependency::identity_capability_satisfied;
use super::constants::*;
use super::header::Header;
use crate::store::depends::Dependency;
use crate::store::lifecycle::{
    LifecycleScript, TriggerDecl, TRIGGER_KIND_RPM, TRIGGER_KIND_UNSUPPORTED_RPM,
};

pub(super) fn parse_scripts(header: &Header) -> Vec<LifecycleScript> {
    let mut scripts = Vec::new();
    for (name, tag, prog) in [
        ("pretrans", TAG_PRETRANS, TAG_PRETRANSPROG),
        ("pre", TAG_PREIN, TAG_PREINPROG),
        ("post", TAG_POSTIN, TAG_POSTINPROG),
        ("preun", TAG_PREUN, TAG_PREUNPROG),
        ("postun", TAG_POSTUN, TAG_POSTUNPROG),
        ("posttrans", TAG_POSTTRANS, TAG_POSTTRANSPROG),
    ] {
        if let Some(body) = header.string(tag) {
            let interpreter = header.string(prog).or_else(|| {
                header
                    .string_array(prog)
                    .and_then(|values| values.into_iter().next())
            });
            scripts.push(LifecycleScript {
                name: name.to_string(),
                interpreter,
                body,
            });
        }
    }
    scripts
}

pub(super) fn parse_triggers(header: &Header) -> Vec<TriggerDecl> {
    let mut triggers = Vec::new();
    let trigger_scripts = header.string_array(TAG_TRIGGERSCRIPTS).unwrap_or_default();
    let trigger_names = header.string_array(TAG_TRIGGERNAME).unwrap_or_default();
    for (index, body) in trigger_scripts.into_iter().enumerate() {
        let name = trigger_names
            .get(index)
            .cloned()
            .or_else(|| trigger_names.first().cloned())
            .unwrap_or_else(|| "*".to_string());
        triggers.push(TriggerDecl {
            kind: TRIGGER_KIND_RPM.to_string(),
            name,
            body: Some(body),
        });
    }
    triggers.extend(parse_rpm_file_triggers(header, false));
    triggers.extend(parse_rpm_file_triggers(header, true));
    triggers
}

/// Parses RPM file triggers (`trans = false`) or transaction file triggers
/// (`trans = true`) into lifecycle trigger declarations. File triggers are
/// not executed: a non-empty script tag becomes a single
/// `unsupported-rpm-trigger` marker.
fn parse_rpm_file_triggers(header: &Header, trans: bool) -> Vec<TriggerDecl> {
    let scripts_tag = if trans {
        TAG_TRANSFILETRIGGERSCRIPTS
    } else {
        TAG_FILETRIGGERSCRIPTS
    };
    let label = if trans {
        "transaction file trigger"
    } else {
        "file trigger"
    };
    let scripts = header.string_array(scripts_tag).unwrap_or_default();
    if scripts.is_empty() {
        return Vec::new();
    }
    vec![TriggerDecl {
        kind: TRIGGER_KIND_UNSUPPORTED_RPM.to_string(),
        name: format!("{label} (file triggers are not supported)"),
        body: None,
    }]
}

pub(super) fn retain_satisfied_depends(
    depends: &mut Vec<Dependency>,
    provides: &[Dependency],
    scripts: &[LifecycleScript],
    name: &str,
    files: &[crate::archive::RpmPayloadFile],
) {
    let mut interpreters = std::collections::BTreeSet::new();
    for shell in [
        "/bin/sh",
        "/bin/bash",
        "/bin/dash",
        "/usr/bin/sh",
        "/usr/bin/bash",
        "/usr/bin/dash",
        "/usr/bin/env",
    ] {
        interpreters.insert(shell.to_string());
    }
    for script in scripts {
        if let Some(line) = script.interpreter.as_deref() {
            for word in line.split_whitespace() {
                if word.starts_with('/') {
                    interpreters.insert(word.to_string());
                }
            }
        }
    }
    let mut own_capabilities: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();
    own_capabilities.insert(name.to_string());
    own_capabilities.insert(format!("config({name})"));
    for file in files {
        own_capabilities.insert(file.path.clone());
    }
    for provide in provides {
        for alternative in &provide.alternatives {
            own_capabilities.insert(alternative.package.clone());
        }
    }
    depends.retain(|dependency| {
        dependency.alternatives.iter().any(|alternative| {
            !interpreters.contains(&alternative.package)
                && !own_capabilities.contains(&alternative.package)
                && !identity_capability_satisfied(&alternative.package)
        })
    });
}
