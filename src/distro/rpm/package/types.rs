//! RPM package model types.

use crate::store::depends::Dependency;
use crate::store::plan::PackageMetadata;

pub(crate) struct RpmHost;

#[derive(Debug, Clone)]
pub(crate) struct RpmPackage {
    pub(crate) metadata: PackageMetadata,
    pub(crate) provides: Vec<Dependency>,
    pub(crate) payload_offset: u64,
    pub(crate) payload_compressor: Option<String>,
    pub(crate) scripts: Vec<crate::store::lifecycle::LifecycleScript>,
    pub(crate) triggers: Vec<crate::store::lifecycle::TriggerDecl>,
    pub(crate) files: Vec<crate::archive::RpmPayloadFile>,
    pub(crate) file_capabilities: std::collections::BTreeMap<String, Vec<u8>>,
}
