use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use zeroize::Zeroize;

const PRIVATE_KEY: &str = "signing.key";
pub fn sign_bytes(data: &[u8], paths: &crate::paths::Paths) -> Result<Option<String>> {
    let key_path = paths.config_etc().join(PRIVATE_KEY);
    if !key_path.exists() {
        return Ok(None);
    }
    require_private_key(&key_path)?;
    let mut bytes = read_regular_nofollow(&key_path)?;
    let mut arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .context("signing key has wrong length")?;
    bytes.zeroize();
    let signing = SigningKey::from_bytes(&arr);
    arr.zeroize();
    let sig = signing.sign(data);
    Ok(Some(hex(&sig.to_bytes())))
}

pub fn verify_bytes(data: &[u8], signature_hex: &str, trusted_dir: &Path) -> Result<bool> {
    let sig_bytes = unhex(signature_hex)?;
    let sig = Signature::from_slice(&sig_bytes).context("malformed signature")?;
    if !trusted_dir.exists() {
        return Ok(false);
    }
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::symlink_metadata(trusted_dir)
            .with_context(|| format!("reading {}", trusted_dir.display()))?;
        if !meta.file_type().is_dir() || meta.uid() != 0 || meta.permissions().mode() & 0o022 != 0 {
            bail!(
                "{} is not a root-owned directory writable only by root; trusted keys are refused",
                trusted_dir.display()
            );
        }
    }
    for entry in fs::read_dir(trusted_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path)
            .with_context(|| format!("reading the trusted key {}", path.display()))?;
        if meta.file_type().is_dir() {
            continue;
        }
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            bail!("trusted key {} is not a regular file", path.display());
        }
        require_trusted_key(&path, &meta)?;
        let key_bytes = fs::read(&path)
            .with_context(|| format!("reading the trusted key {}", path.display()))?;
        let arr: [u8; 32] = key_bytes.as_slice().try_into().with_context(|| {
            format!(
                "trusted key {} is not a 32-byte Ed25519 public key",
                path.display()
            )
        })?;
        let key = VerifyingKey::from_bytes(&arr).with_context(|| {
            format!("trusted key {} is not a valid Ed25519 key", path.display())
        })?;
        if key.verify_strict(data, &sig).is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// True when the directory holds at least one key file. A missing directory means
/// "no trusted keys"; a directory that cannot be read is an error.
pub fn has_trusted_keys(dir: &Path) -> Result<bool> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).with_context(|| format!("reading {}", dir.display())),
    };
    let mut found = false;
    for entry in entries {
        let entry = entry.with_context(|| format!("reading {}", dir.display()))?;
        let file_type = entry
            .file_type()
            .with_context(|| format!("reading {}", entry.path().display()))?;
        if file_type.is_symlink() {
            bail!(
                "trusted key {} is a symbolic link; only regular key files are accepted",
                entry.path().display()
            );
        }
        if !file_type.is_file() {
            if file_type.is_dir() {
                continue;
            }
            bail!(
                "trusted key {} is not a regular file",
                entry.path().display()
            );
        }
        let meta = std::fs::symlink_metadata(entry.path())
            .with_context(|| format!("reading {}", entry.path().display()))?;
        if meta.len() != 32 {
            bail!(
                "trusted key {} is {} bytes, not a 32-byte Ed25519 public key",
                entry.path().display(),
                meta.len()
            );
        }
        let key_bytes = fs::read(entry.path())
            .with_context(|| format!("reading {}", entry.path().display()))?;
        let key: [u8; 32] = key_bytes.as_slice().try_into().map_err(|_| {
            anyhow::anyhow!(
                "trusted key {} is not a 32-byte Ed25519 public key",
                entry.path().display()
            )
        })?;
        VerifyingKey::from_bytes(&key).with_context(|| {
            format!(
                "trusted key {} is not a valid Ed25519 key",
                entry.path().display()
            )
        })?;
        found = true;
    }
    Ok(found)
}

/// Refuses a trusted public key that another account can replace.
fn require_trusted_key(path: &Path, meta: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if meta.uid() != 0 {
        bail!(
            "{} is owned by uid {}, not root; it is refused as a trusted key",
            path.display(),
            meta.uid()
        );
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        bail!(
            "{} is writable beyond its owner (mode {:03o}); it is refused as a trusted key",
            path.display(),
            mode
        );
    }
    Ok(())
}

/// Refuses a signing key that other accounts can read.
fn require_private_key(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!("signing key {} disappeared", path.display())
        }
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", path.display()));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        bail!("signing key {} is not a regular file", path.display());
    }
    let mode = meta.permissions().mode() & 0o777;
    let owner = std::os::unix::fs::MetadataExt::uid(&meta);
    if owner != 0 {
        bail!(
            "{} is owned by uid {owner}, not root; a key reachable by another account \
             cannot sign (chown root:root {})",
            path.display(),
            path.display()
        );
    }
    if mode & 0o077 != 0 {
        bail!(
            "{} is readable beyond its owner (mode {:03o}); signing is refused until it is 600 \
             (run chmod 600 {})",
            path.display(),
            mode,
            path.display()
        );
    }
    Ok(())
}

fn read_regular_nofollow(path: &Path) -> Result<Vec<u8>> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    if !file
        .metadata()
        .with_context(|| format!("reading metadata for {}", path.display()))?
        .is_file()
    {
        bail!("{} is not a regular file", path.display());
    }
    let mut contents = Vec::new();
    file.read_to_end(&mut contents)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(contents)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        bail!("odd length hex signature");
    }
    let chars: Vec<char> = text.chars().collect();
    if !chars.iter().all(|c| c.is_ascii_hexdigit()) {
        bail!("signature is not hexadecimal");
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in chars.chunks(2) {
        let s: String = pair.iter().collect();
        out.push(u8::from_str_radix(&s, 16).with_context(|| format!("bad hex byte '{s}'"))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signed_hex_byte_must_be_hexadecimal() {
        assert!(unhex("+f").is_err());
        assert!(unhex("0f").is_ok());
        assert!(unhex("0f0").is_err());
    }

    #[test]
    fn a_world_writable_trusted_key_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let signature = key.sign(b"payload");
        let public = key.verifying_key().to_bytes();
        let path = dir.path().join("trusted.pub");
        fs::write(&path, public).expect("write key");
        fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))
            .expect("writable key mode");
        let error = verify_bytes(b"payload", &hex(&signature.to_bytes()), dir.path())
            .expect_err("world-writable key was accepted");
        assert!(
            error.to_string().contains("writable"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_matching_trusted_key_accepts_a_valid_signature() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let signature = key.sign(b"payload");
        let public = key.verifying_key().to_bytes();
        fs::write(dir.path().join("trusted.pub"), public).expect("write key");
        assert!(
            verify_bytes(b"payload", &hex(&signature.to_bytes()), dir.path())
                .expect("verify signature"),
            "a matching trusted key did not verify a valid signature"
        );
    }

    #[test]
    fn a_malformed_trusted_key_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("trusted.pub"), b"not a key").expect("write key");
        let error = has_trusted_keys(dir.path()).expect_err("malformed key was accepted");
        assert!(
            error.to_string().contains("32-byte"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_valid_trusted_key_is_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let public = SigningKey::from_bytes(&[7u8; 32])
            .verifying_key()
            .to_bytes();
        fs::write(dir.path().join("trusted.pub"), public).expect("write key");
        assert!(has_trusted_keys(dir.path()).expect("read keys"));
    }

    #[test]
    fn an_empty_trusted_key_directory_has_no_keys() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(!has_trusted_keys(dir.path()).expect("read keys"));
    }
}
