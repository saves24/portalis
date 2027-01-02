//! Package lifecycle records.

use serde::{Deserialize, Serialize};

pub(crate) use crate::store::PackageFormat;

pub(crate) const TRIGGER_KIND_RPM: &str = "rpm-trigger";
pub(crate) const TRIGGER_KIND_RPM_FILE: &str = "rpm-file-trigger";
pub(crate) const TRIGGER_KIND_RPM_TRANSFILE: &str = "rpm-transfile-trigger";
pub(crate) const TRIGGER_KIND_ARCH_HOOK: &str = "arch-hook";
pub(crate) const TRIGGER_KIND_UNSUPPORTED: &str = "unsupported-trigger";
pub(crate) const TRIGGER_KIND_UNSUPPORTED_RPM: &str = "unsupported-rpm-trigger";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LifecycleScript {
    pub(crate) name: String,
    pub(crate) interpreter: Option<String>,
    pub(crate) body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TriggerDecl {
    pub(crate) kind: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PackageLifecycle {
    pub(crate) format: PackageFormat,
    pub(crate) name: String,
    pub(crate) version: String,
    #[serde(default)]
    pub(crate) scripts: Vec<LifecycleScript>,
    #[serde(default)]
    pub(crate) triggers: Vec<TriggerDecl>,
    #[serde(default)]
    pub(crate) config_files: Vec<String>,
    #[serde(skip)]
    pub(crate) templates: Option<String>,
}

impl PackageLifecycle {
    pub(crate) fn script(&self, name: &str) -> Option<&LifecycleScript> {
        self.scripts.iter().find(|script| script.name == name)
    }
}

