use anyhow::Result;

use crate::paths::Paths;
use crate::util;

pub(crate) fn config_bool(paths: &Paths, section: &str, key: &str) -> Result<bool> {
    let conf = util::load_conf(&paths.config_file())?;
    conf.flag(&format!("{section}.{key}"), false)
}

/// True when a Portalis manifest must verify with a trusted local key.
///
/// This is local manifest trust; it does not validate an upstream package
/// signature. Prebuilt archives are refused only when this setting is
/// explicitly enabled; otherwise they follow their format-specific checks and
/// warnings.
pub(crate) fn require_signature(paths: &Paths) -> Result<bool> {
    config_bool(paths, "security", "require_signature")
}
