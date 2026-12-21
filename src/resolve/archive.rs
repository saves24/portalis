use anyhow::Result;

pub(super) fn archive_identity(target: &str) -> Result<(std::path::PathBuf, String)> {
    let path = std::path::Path::new(target);
    if !path.exists() {
        return Err(crate::error::Coded::new(
            crate::error::Code::InputMissing,
            format!(
                "install requires an archive path (no such file: {})",
                path.display()
            ),
        )
        .into());
    }
    if !path.is_file() {
        return Err(crate::error::Coded::new(
            crate::error::Code::InputMissing,
            format!("{} is not a regular file", path.display()),
        )
        .into());
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} has no file name", path.display()))?
        .to_string_lossy()
        .to_string();
    Ok((path.to_path_buf(), file_name))
}
