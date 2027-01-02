use anyhow::Result;

pub(crate) fn tmpfiles_config_dir_rules(_text: &str) -> Result<Vec<String>> {
    Ok(Vec::new())
}

pub(crate) fn sysusers_config_rules(_text: &str) -> Result<()> {
    Ok(())
}

pub(crate) fn sysusers_config_is_allowed(_text: &str) -> Result<()> {
    Ok(())
}

pub(crate) fn tmpfiles_config_is_allowed(_text: &str) -> Result<()> {
    Ok(())
}
