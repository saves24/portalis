use anyhow::{bail, Context, Result};
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::USER_SANDBOX_APPARMOR_PROFILE;

pub(crate) fn ensure_system_apparmor_profile() -> Result<()> {
    let directory = Path::new("/etc/apparmor.d");
    let metadata = std::fs::symlink_metadata(directory).ok();
    if !metadata.as_ref().is_some_and(|metadata| metadata.is_dir()) {
        return Ok(());
    }
    let Some(parser) = crate::util::trusted_program("apparmor_parser") else {
        crate::util::warn(format_args!(
            "apparmor_parser is not available; skipping the portalis-user-pstratum profile"
        ));
        return Ok(());
    };
    let profile = directory.join("portalis-user-pstratum");
    let previous = match std::fs::symlink_metadata(&profile) {
        Ok(metadata) => {
            if !metadata.is_file() {
                bail!(
                    "{} is not a regular file; remove it so Portalis can install the profile",
                    profile.display()
                );
            }
            Some(
                std::fs::read(&profile)
                    .with_context(|| format!("reading {}", profile.display()))?,
            )
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("inspecting {}", profile.display()))
        }
    };
    let changed = previous.as_deref() != Some(USER_SANDBOX_APPARMOR_PROFILE.as_bytes());
    let loaded = std::fs::read_to_string("/sys/kernel/security/apparmor/profiles")
        .is_ok_and(|profiles| profiles.contains("portalis-user-pstratum"));
    if !changed && loaded {
        return Ok(());
    }
    let mut wrote = false;
    if changed {
        use std::os::unix::fs::OpenOptionsExt;
        let temp = directory.join(format!(
            ".portalis-user-pstratum.new.{}",
            std::process::id()
        ));
        let temp_path = temp.clone();
        let write_result = (|| -> Result<()> {
            let mut output = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(&temp_path)
                .with_context(|| format!("creating {}", temp_path.display()))?;
            output
                .write_all(USER_SANDBOX_APPARMOR_PROFILE.as_bytes())
                .with_context(|| format!("writing {}", temp_path.display()))?;
            output
                .sync_all()
                .with_context(|| format!("syncing {}", temp_path.display()))?;
            drop(output);
            std::fs::set_permissions(&temp_path, std::fs::Permissions::from_mode(0o644))
                .with_context(|| format!("setting permissions on {}", temp_path.display()))?;
            std::fs::rename(&temp_path, &profile).with_context(|| {
                format!("renaming {} to {}", temp_path.display(), profile.display())
            })?;
            crate::util::sync_dir(directory)
                .with_context(|| format!("syncing {}", directory.display()))?;
            Ok(())
        })();
        if let Err(error) = write_result {
            let _ = std::fs::remove_file(&temp_path);
            return Err(error);
        }
        wrote = true;
    }
    let output = std::process::Command::new(&parser)
        .arg("-r")
        .arg(&profile)
        .output()
        .with_context(|| format!("running {}", parser.display()))?;
    if !output.status.success() {
        if let Some(previous) = previous.as_deref().filter(|_| wrote) {
            std::fs::write(&profile, previous)
                .with_context(|| format!("restoring {}", profile.display()))?;
        } else if wrote {
            let _ = std::fs::remove_file(&profile);
        }
        bail!(
            "apparmor_parser failed for {}:\n{}",
            profile.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}
