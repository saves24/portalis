//! Persistent host service accounts and groups for store services.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::detect::RuntimeCapability;
use crate::paths::Paths;

const REGISTRY_FILE: &str = "host-accounts.json";
const SYSUSERS_FILE: &str = "/usr/local/lib/sysusers.d/portalis-managed-accounts.conf";
const SYSUSERS_DROPIN: &str =
    "/usr/local/lib/systemd/system/systemd-sysusers.service.d/portalis.conf";
const SYSUSERS_DROPIN_BODY: &str = "[Unit]\nConditionNeedsUpdate=\n";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Registry {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    users: BTreeMap<String, AccountRecord>,
    #[serde(default)]
    groups: BTreeMap<String, GroupRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AccountRecord {
    uid: u32,
    gid: u32,
    #[serde(default)]
    gecos: String,
    #[serde(default)]
    home: String,
    #[serde(default)]
    shell: String,
    #[serde(default)]
    stores: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GroupRecord {
    gid: u32,
    #[serde(default)]
    stores: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct PasswdRow {
    name: String,
    uid: u32,
    gid: u32,
    gecos: String,
    home: String,
    shell: String,
}

#[derive(Debug, Clone)]
struct GroupRow {
    name: String,
    gid: u32,
}

#[derive(Debug, Clone, Default)]
struct UserDecl {
    preferred_uid: Option<u32>,
    preferred_gid: Option<u32>,
    gecos: Option<String>,
    home: Option<String>,
    shell: Option<String>,
    group: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct GroupDecl {
    preferred_gid: Option<u32>,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedUser {
    pub(crate) name: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) gecos: String,
    pub(crate) home: String,
    pub(crate) shell: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedGroup {
    pub(crate) name: String,
    pub(crate) gid: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct PreparedAccounts {
    pub(crate) store_id: String,
    pub(crate) users: Vec<ResolvedUser>,
    pub(crate) groups: Vec<ResolvedGroup>,
}

impl PreparedAccounts {
    pub(crate) fn is_empty(&self) -> bool {
        self.users.is_empty() && self.groups.is_empty()
    }
}

fn registry_path(paths: &Paths) -> PathBuf {
    paths.state_dir().join(REGISTRY_FILE)
}

fn host_file(paths: &Paths, logical: &str) -> PathBuf {
    paths.under_path(Path::new(logical))
}

fn read_passwd(path: &Path) -> Result<Vec<PasswdRow>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    Ok(parse_passwd_text(&text))
}

fn parse_passwd_text(text: &str) -> Vec<PasswdRow> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        let Ok(uid) = fields[2].parse::<u32>() else {
            continue;
        };
        let Ok(gid) = fields[3].parse::<u32>() else {
            continue;
        };
        rows.push(PasswdRow {
            name: fields[0].to_string(),
            uid,
            gid,
            gecos: fields[4].to_string(),
            home: fields[5].to_string(),
            shell: fields[6].to_string(),
        });
    }
    rows
}

fn read_group(path: &Path) -> Result<Vec<GroupRow>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    Ok(parse_group_text(&text))
}

fn parse_group_text(text: &str) -> Vec<GroupRow> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 3 {
            continue;
        }
        let Ok(gid) = fields[2].parse::<u32>() else {
            continue;
        };
        rows.push(GroupRow {
            name: fields[0].to_string(),
            gid,
        });
    }
    rows
}

fn valid_account_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'$' | b'.'))
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .any(|byte| byte.is_ascii_alphabetic() || byte == b'_')
}

fn safe_gecos(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|character| {
            !character.is_control() && *character != ':' && *character != '"' && *character != '\\'
        })
        .collect();
    if cleaned.trim().is_empty() {
        "-".to_string()
    } else {
        cleaned.trim().to_string()
    }
}

fn safe_home(value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() || value == "-" {
        return Ok("/nonexistent".to_string());
    }
    if !value.starts_with('/')
        || value.chars().any(char::is_control)
        || value.split('/').any(|part| part == "..")
    {
        bail!("invalid service account home directory: {value:?}");
    }
    Ok(value.to_string())
}

fn safe_shell(value: &str) -> String {
    let value = value.trim();
    if matches!(
        value,
        "/bin/false" | "/usr/bin/false" | "/usr/sbin/nologin" | "/sbin/nologin"
    ) {
        value.to_string()
    } else {
        "/usr/sbin/nologin".to_string()
    }
}

fn valid_system_id(id: u32) -> bool {
    id > 0 && id != 65534
}

fn allocate_id(preferred: Option<u32>, occupied: &BTreeSet<u32>) -> Result<u32> {
    if let Some(id) = preferred {
        if valid_system_id(id) && !occupied.contains(&id) {
            return Ok(id);
        }
    }
    for id in 100..=999 {
        if !occupied.contains(&id) {
            return Ok(id);
        }
    }
    for id in 1000..=60000 {
        if !occupied.contains(&id) {
            return Ok(id);
        }
    }
    bail!("no free system UID/GID available for a Portalis service account")
}

fn tokenize_sysusers(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote = false;
    let mut escape = false;
    for character in line.chars() {
        if escape {
            current.push(character);
            escape = false;
            continue;
        }
        match character {
            '\\' if quote => escape = true,
            '"' => quote = !quote,
            '#' if !quote && current.is_empty() => break,
            c if c.is_whitespace() && !quote => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn parse_sysusers_file(
    text: &str,
    users: &mut BTreeMap<String, UserDecl>,
    groups: &mut BTreeMap<String, GroupDecl>,
) -> Result<()> {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens = tokenize_sysusers(line);
        let Some(kind) = tokens.first().map(String::as_str) else {
            continue;
        };
        match kind.trim_end_matches('!') {
            "u" => {
                let Some(name) = tokens.get(1) else { continue };
                if name == "root" {
                    continue;
                }
                if !valid_account_name(name) {
                    bail!("invalid sysusers account name: {name:?}");
                }
                let mut decl = users.get(name).cloned().unwrap_or_default();
                if let Some(id) = tokens.get(2).map(String::as_str) {
                    if id != "-" {
                        let (uid, gid) = match id.split_once(':') {
                            Some((uid, gid)) => (Some(uid), Some(gid)),
                            None => (Some(id), None),
                        };
                        if let Some(uid) = uid.and_then(|value| value.parse::<u32>().ok()) {
                            decl.preferred_uid = Some(uid);
                        }
                        if let Some(gid) = gid.and_then(|value| value.parse::<u32>().ok()) {
                            decl.preferred_gid = Some(gid);
                        }
                    }
                }
                if let Some(gecos) = tokens.get(3) {
                    if gecos != "-" {
                        decl.gecos = Some(safe_gecos(gecos));
                    }
                }
                if let Some(home) = tokens.get(4) {
                    decl.home = Some(safe_home(home)?);
                }
                if let Some(shell) = tokens.get(5) {
                    decl.shell = Some(safe_shell(shell));
                }
                users.insert(name.clone(), decl);
            }
            "g" => {
                let Some(name) = tokens.get(1) else { continue };
                if name == "root" {
                    continue;
                }
                if !valid_account_name(name) {
                    bail!("invalid sysusers group name: {name:?}");
                }
                let mut decl = groups.get(name).cloned().unwrap_or_default();
                if let Some(gid) = tokens.get(2).and_then(|value| value.parse::<u32>().ok()) {
                    if valid_system_id(gid) {
                        decl.preferred_gid = Some(gid);
                    }
                }
                groups.insert(name.clone(), decl);
            }
            "m" | "r" => {}
            other => {
                bail!("unsupported sysusers.d entry type: {other:?}");
            }
        }
    }
    Ok(())
}

fn parse_unit_accounts(
    text: &str,
    users: &mut BTreeMap<String, UserDecl>,
    groups: &mut BTreeMap<String, GroupDecl>,
) -> Result<()> {
    let mut dynamic_user = false;
    let mut unit_users = Vec::new();
    let mut unit_groups = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(value) = line.strip_prefix("DynamicUser=") {
            dynamic_user = value.trim().eq_ignore_ascii_case("yes")
                || value.trim().eq_ignore_ascii_case("true");
        } else if let Some(value) = line.strip_prefix("User=") {
            unit_users.push(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("Group=") {
            unit_groups.push(value.trim().to_string());
        }
    }
    if dynamic_user {
        return Ok(());
    }
    for group in unit_groups {
        if group.is_empty()
            || group == "root"
            || group.starts_with('%')
            || group.parse::<u32>().is_ok()
        {
            continue;
        }
        if !valid_account_name(&group) {
            bail!("invalid systemd unit group name: {group:?}");
        }
        groups.entry(group.clone()).or_default();
    }
    for user in unit_users {
        if user.is_empty() || user == "root" || user.starts_with('%') || user.parse::<u32>().is_ok()
        {
            continue;
        }
        if !valid_account_name(&user) {
            bail!("invalid systemd unit user name: {user:?}");
        }
        let decl = users.entry(user.clone()).or_default();
        decl.home.get_or_insert_with(|| "/nonexistent".to_string());
        decl.shell
            .get_or_insert_with(|| "/usr/sbin/nologin".to_string());
    }
    Ok(())
}

fn store_path_without_symlinks(store_root: &Path, target: &str) -> Result<PathBuf> {
    let normalized = if target.starts_with('/') {
        target.to_string()
    } else {
        format!("/{target}")
    };
    let target = normalized.as_str();
    if target.split('/').any(|part| part == "..") {
        bail!("invalid store file path: {target}");
    }
    let root_meta = fs::symlink_metadata(store_root)
        .with_context(|| format!("reading store root {}", store_root.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        bail!(
            "store root is not a real directory: {}",
            store_root.display()
        );
    }
    let relative = target.trim_start_matches('/');
    if relative.is_empty() {
        bail!("invalid empty store file path");
    }
    let mut current = store_root.to_path_buf();
    let components: Vec<&str> = relative
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    for (index, part) in components.iter().enumerate() {
        if *part == "." || *part == ".." {
            bail!("invalid store file path component in {target}");
        }
        current.push(part);
        let metadata = fs::symlink_metadata(&current)
            .with_context(|| format!("reading store file {}", target))?;
        if metadata.file_type().is_symlink() {
            bail!("refusing symlinked store file path: {target}");
        }
        let last = index + 1 == components.len();
        if !last && !metadata.is_dir() {
            bail!("store file parent is not a directory: {target}");
        }
        if last && !metadata.file_type().is_file() {
            bail!("store file is not a regular file: {target}");
        }
    }
    Ok(current)
}

pub(crate) fn read_store_text(store_root: &Path, target: &str) -> Result<Option<String>> {
    let path = match store_path_without_symlinks(store_root, target) {
        Ok(path) => path,
        Err(_) => {
            let relative = target.trim_start_matches('/');
            if !store_root.join(relative).exists()
                && fs::symlink_metadata(store_root.join(relative)).is_err()
            {
                return Ok(None);
            }
            let _ = store_path_without_symlinks(store_root, target)?;
            return Ok(None);
        }
    };
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .with_context(|| format!("reading store file {target}"))?;
    let mut text = String::new();
    use std::io::Read;
    file.read_to_string(&mut text)
        .with_context(|| format!("reading store file {target}"))?;
    Ok(Some(text))
}

pub(crate) fn validate_sysusers_config(text: &str) -> Result<()> {
    for (number, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens = sysusers_tokens(line)
            .with_context(|| format!("sysusers config line {}", number + 1))?;
        if tokens.is_empty() {
            continue;
        }
        let kind = tokens[0].trim_end_matches('!');
        match kind {
            "u" | "g" | "m" | "r" => {}
            other => bail!(
                "unsupported sysusers.d directive {:?} on line {}",
                other,
                number + 1
            ),
        }
        if tokens.len() < 2 || tokens[1].is_empty() {
            bail!("sysusers.d entry is missing a name on line {}", number + 1);
        }
        if matches!(kind, "u" | "g" | "m")
            && (!valid_account_name(&tokens[1])
                || matches!(tokens[1].as_str(), "root" | "nobody" | "daemon"))
        {
            bail!("invalid sysusers.d account name on line {}", number + 1);
        }
        if tokens.len() > 7 {
            bail!("too many sysusers.d fields on line {}", number + 1);
        }
        if tokens
            .iter()
            .skip(1)
            .any(|token| token.chars().any(char::is_control))
        {
            bail!("unsafe control character in sysusers.d line {}", number + 1);
        }
        if kind == "u" {
            if let Some(home) = tokens.get(4).map(String::as_str) {
                if home != "-"
                    && (!home.starts_with('/')
                        || home.split('/').any(|part| part == ".." || part == "."))
                {
                    bail!("unsafe sysusers.d home path on line {}", number + 1);
                }
            }
        }
    }
    Ok(())
}

fn sysusers_tokens(line: &str) -> Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if quoted {
            if ch == '"' {
                quoted = false;
            } else if ch == '\\' {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            quoted = true;
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if quoted {
        bail!("unterminated quote in sysusers.d configuration");
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Ok(tokens)
}

pub(crate) fn validate_tmpfiles_config(text: &str) -> Result<()> {
    for (number, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            bail!("tmpfiles.d entry is missing fields on line {}", number + 1);
        }
        let kind = fields[0].trim_end_matches('+');
        if !matches!(
            kind,
            "d" | "D"
                | "f"
                | "F"
                | "L"
                | "z"
                | "Z"
                | "v"
                | "q"
                | "Q"
                | "w"
                | "e"
                | "p"
                | "P"
                | "c"
                | "b"
                | "C"
                | "x"
                | "X"
                | "r"
                | "R"
                | "t"
                | "T"
                | "a"
                | "A"
        ) {
            bail!(
                "unsupported tmpfiles.d directive {:?} on line {}",
                fields[0],
                number + 1
            );
        }
        let path = fields[1];
        let allowed_root = [
            "/run/",
            "/var/run/",
            "/var/lib/",
            "/var/log/",
            "/var/cache/",
            "/var/spool/",
            "/var/tmp/",
            "/tmp/",
            "/opt/",
            "/srv/",
        ]
        .iter()
        .any(|root| path.starts_with(root));
        let forbidden = path.starts_with("/etc/portalis")
            || path.starts_with("/var/lib/portalis")
            || path.starts_with("/var/db/portalis")
            || path.starts_with("/var/log/portalis")
            || path.starts_with("/usr/lib/portalis")
            || path.starts_with("/run/portalis")
            || path.starts_with("/var/run/portalis");
        if !path.starts_with('/')
            || !allowed_root
            || forbidden
            || path.split('/').any(|part| part == ".." || part == ".")
            || path.chars().any(char::is_control)
        {
            bail!("unsafe tmpfiles.d path on line {}", number + 1);
        }
        if fields.len() > 8 {
            bail!("too many tmpfiles.d fields on line {}", number + 1);
        }
        if let Some(mode) = fields.get(2) {
            if *mode != "-" {
                let mode = mode.strip_prefix('0').unwrap_or(mode);
                let parsed = u32::from_str_radix(mode, 8)
                    .with_context(|| format!("invalid tmpfiles.d mode on line {}", number + 1))?;
                if parsed & 0o6000 != 0 {
                    bail!(
                        "tmpfiles.d mode may not carry setuid/setgid bits on line {}",
                        number + 1
                    );
                }
            }
        }
        for field in fields.iter().skip(3).take(2) {
            if *field != "-" && !valid_account_name(field) && field.parse::<u32>().is_err() {
                bail!("invalid tmpfiles.d owner/group on line {}", number + 1);
            }
        }
    }
    Ok(())
}

fn store_relative_path(store_root: &Path, target: &str) -> Result<PathBuf> {
    if !target.starts_with('/') || target.split('/').any(|part| part == "..") {
        bail!("invalid store account config path: {target}");
    }
    let path = store_path_without_symlinks(store_root, target)?;
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("refusing symlinked store account config: {target}")
        }
        Ok(metadata) if metadata.file_type().is_file() => Ok(path),
        Ok(_) => bail!("store account config is not a regular file: {target}"),
        Err(error) => Err(error).with_context(|| format!("reading store account config {target}")),
    }
}

fn collect_declarations(
    store_root: &Path,
    detected: &RuntimeCapability,
) -> Result<(BTreeMap<String, UserDecl>, BTreeMap<String, GroupDecl>)> {
    let mut users: BTreeMap<String, UserDecl> = BTreeMap::new();
    let mut groups: BTreeMap<String, GroupDecl> = BTreeMap::new();

    let passwd_text = read_store_text(store_root, "etc/passwd")?.unwrap_or_default();
    for row in &parse_passwd_text(&passwd_text) {
        if matches!(row.name.as_str(), "root" | "nobody") {
            continue;
        }
        if !valid_account_name(&row.name) {
            bail!(
                "invalid service account name created by package scripts: {:?}",
                row.name
            );
        }
        let decl = users.entry(row.name.clone()).or_default();
        decl.preferred_uid = Some(row.uid);
        decl.preferred_gid = Some(row.gid);
        decl.gecos = Some(safe_gecos(&row.gecos));
        decl.home = Some(safe_home(&row.home)?);
        decl.shell = Some(safe_shell(&row.shell));
    }
    let group_text = read_store_text(store_root, "etc/group")?.unwrap_or_default();
    for row in &parse_group_text(&group_text) {
        if row.name == "root" {
            continue;
        }
        if !valid_account_name(&row.name) {
            bail!(
                "invalid service group name created by package scripts: {:?}",
                row.name
            );
        }
        groups.entry(row.name.clone()).or_default().preferred_gid = Some(row.gid);
    }
    for target in &detected.sysusers {
        let path = store_relative_path(store_root, target)?;
        let text = fs::read_to_string(&path)
            .with_context(|| format!("reading sysusers config {}", path.display()))?;
        parse_sysusers_file(&text, &mut users, &mut groups)?;
    }
    for target in &detected.services {
        let path = store_relative_path(store_root, target)?;
        let text = fs::read_to_string(&path)
            .with_context(|| format!("reading systemd unit {}", path.display()))?;
        parse_unit_accounts(&text, &mut users, &mut groups)?;
    }
    Ok((users, groups))
}

fn load_registry(paths: &Paths) -> Result<Registry> {
    let path = registry_path(paths);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Registry {
                version: 1,
                ..Registry::default()
            });
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    let mut registry: Registry =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    if registry.version == 0 {
        registry.version = 1;
    }
    Ok(registry)
}

fn write_registry(paths: &Paths, registry: &Registry) -> Result<()> {
    let directory = paths.state_dir();
    fs::create_dir_all(&directory).with_context(|| format!("creating {}", directory.display()))?;
    let mut file = tempfile::NamedTempFile::new_in(&directory)
        .with_context(|| format!("creating account registry in {}", directory.display()))?;
    let data = serde_json::to_vec_pretty(registry)?;
    use std::io::Write;
    file.write_all(&data)?;
    file.as_file().sync_all()?;
    let path = registry_path(paths);
    file.persist(&path)
        .map_err(|error| anyhow::anyhow!("persisting {}: {}", path.display(), error.error))?;
    Ok(())
}

fn sysusers_path(paths: &Paths) -> PathBuf {
    host_file(paths, SYSUSERS_FILE)
}

fn render_sysusers(registry: &Registry) -> String {
    let mut output = String::from("# Generated by Portalis. Do not edit.\n");
    for (name, group) in &registry.groups {
        if group.stores.is_empty() {
            continue;
        }
        output.push_str(&format!("g {name} {} -\n", group.gid));
    }
    for (name, user) in &registry.users {
        if user.stores.is_empty() {
            continue;
        }
        output.push_str(&format!(
            "u {name} {}:{} \"{}\" {} {}\n",
            user.uid,
            user.gid,
            safe_gecos(&user.gecos),
            safe_home(&user.home).unwrap_or_else(|_| "/nonexistent".to_string()),
            safe_shell(&user.shell),
        ));
    }
    output
}

fn write_host_file_atomic(paths: &Paths, path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{} has no parent directory", path.display()))?;
    ensure_root_directory_chain(paths, parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating replacement for {}", path.display()))?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    fs::set_permissions(file.path(), fs::Permissions::from_mode(0o644))?;
    let _persisted = file
        .persist(path)
        .map_err(|error| anyhow::anyhow!("replacing {}: {}", path.display(), error.error))?;
    Ok(())
}

fn write_sysusers_config(paths: &Paths, registry: &Registry) -> Result<()> {
    let path = sysusers_path(paths);
    let content = render_sysusers(registry);
    let has_accounts = content
        .lines()
        .any(|line| !line.is_empty() && !line.starts_with('#'));
    if !has_accounts {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("removing {}", path.display()))
            }
        }
        prune_empty_sysusers_parent(paths, &path);
        let dropin = host_file(paths, SYSUSERS_DROPIN);
        match fs::remove_file(&dropin) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("removing {}", dropin.display()))
            }
        }
        return Ok(());
    }
    write_host_file_atomic(paths, &path, content.as_bytes())?;
    let dropin = host_file(paths, SYSUSERS_DROPIN);
    write_host_file_atomic(paths, &dropin, SYSUSERS_DROPIN_BODY.as_bytes())?;
    Ok(())
}

fn ensure_root_directory_chain(paths: &Paths, directory: &Path) -> Result<()> {
    let root = &paths.root;
    let relative = directory.strip_prefix(root).unwrap_or(directory);
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!(
                    "refusing symlinked host config directory {}",
                    current.display()
                )
            }
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => bail!("{} is not a directory", current.display()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current)
                    .with_context(|| format!("creating {}", current.display()))?;
                fs::set_permissions(&current, fs::Permissions::from_mode(0o755))?;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", current.display()))
            }
        }
    }
    Ok(())
}

fn prune_empty_sysusers_parent(paths: &Paths, path: &Path) {
    let Some(parent) = path.parent() else { return };
    if parent.ends_with("sysusers.d") {
        let _ = fs::remove_dir(parent);
        let _ = paths;
    }
}

fn sysusers_binary() -> Result<PathBuf> {
    if let Some(path) = crate::util::trusted_program("systemd-sysusers") {
        return Ok(path);
    }
    for candidate in ["/usr/bin/systemd-sysusers", "/bin/systemd-sysusers"] {
        let path = Path::new(candidate);
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
    }
    bail!("systemd-sysusers is required to persist host service accounts")
}

fn run_sysusers(paths: &Paths) -> Result<()> {
    let config = sysusers_path(paths);
    let binary = sysusers_binary()?;
    let mut command = Command::new(binary);
    if paths.root != Path::new("/") {
        command.arg(format!("--root={}", paths.root.display()));
    }
    command.arg(&config);
    let output = command
        .output()
        .context("running systemd-sysusers for Portalis service accounts")?;
    if !output.status.success() {
        bail!(
            "systemd-sysusers failed for Portalis service accounts: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

fn rewrite_file_fields(
    store_root: &Path,
    target: &str,
    field_rewrites: &BTreeMap<String, (u32, u32)>,
    group_mode: bool,
) -> Result<()> {
    let Some(text) = read_store_text(store_root, target)? else {
        return Ok(());
    };
    let path = store_path_without_symlinks(store_root, target)?;
    let mut output = String::new();
    let mut changed = false;
    for line in text.lines() {
        let mut fields: Vec<String> = line.split(':').map(str::to_string).collect();
        if group_mode {
            if fields.len() >= 3 {
                if let Some((_, gid)) = field_rewrites.get(&fields[0]) {
                    let next = gid.to_string();
                    if fields[2] != next {
                        fields[2] = next;
                        changed = true;
                    }
                }
            }
        } else if fields.len() >= 4 {
            if let Some((uid, gid)) = field_rewrites.get(&fields[0]) {
                let next_uid = uid.to_string();
                let next_gid = gid.to_string();
                if fields[2] != next_uid {
                    fields[2] = next_uid;
                    changed = true;
                }
                if fields[3] != next_gid {
                    fields[3] = next_gid;
                    changed = true;
                }
            }
        }
        output.push_str(&fields.join(":"));
        output.push('\n');
    }
    if changed {
        let parent = path
            .parent()
            .with_context(|| format!("{} has no parent", path.display()))?;
        let mut file = tempfile::NamedTempFile::new_in(parent)
            .with_context(|| format!("creating replacement for {}", path.display()))?;
        file.write_all(output.as_bytes())?;
        file.as_file().sync_all()?;
        let permissions = fs::metadata(&path)?.permissions();
        file.as_file().set_permissions(permissions)?;
        let _persisted = file
            .persist(&path)
            .map_err(|error| anyhow::anyhow!("replacing {}: {}", path.display(), error.error))?;
    }
    Ok(())
}

fn chown_store_tree(
    root: &Path,
    uid_map: &BTreeMap<u32, u32>,
    gid_map: &BTreeMap<u32, u32>,
) -> Result<()> {
    if uid_map.is_empty() && gid_map.is_empty() {
        return Ok(());
    }
    fn walk(path: &Path, uid_map: &BTreeMap<u32, u32>, gid_map: &BTreeMap<u32, u32>) -> Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        let uid = uid_map
            .get(&metadata.uid())
            .copied()
            .unwrap_or(metadata.uid());
        let gid = gid_map
            .get(&metadata.gid())
            .copied()
            .unwrap_or(metadata.gid());
        if uid != metadata.uid() || gid != metadata.gid() {
            let c_path = CString::new(path.as_os_str().as_bytes())
                .with_context(|| format!("invalid store path {}", path.display()))?;
            if unsafe { libc::lchown(c_path.as_ptr(), uid, gid) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("changing ownership of {}", path.display()));
            }
        }
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            for entry in fs::read_dir(path)? {
                walk(&entry?.path(), uid_map, gid_map)?;
            }
        }
        Ok(())
    }
    walk(root, uid_map, gid_map)
}

pub(crate) fn prepare_store_accounts(
    paths: &Paths,
    store_id: &str,
    store_root: &Path,
    detected: &RuntimeCapability,
) -> Result<PreparedAccounts> {
    let (user_decls, mut group_decls) = collect_declarations(store_root, detected)?;
    if user_decls.is_empty() && group_decls.is_empty() {
        return Ok(PreparedAccounts {
            store_id: store_id.to_string(),
            users: Vec::new(),
            groups: Vec::new(),
        });
    }
    for (name, decl) in &user_decls {
        let group_name = decl.group.clone().unwrap_or_else(|| name.clone());
        let group = group_decls.entry(group_name).or_default();
        if group.preferred_gid.is_none() && decl.group.is_none() {
            group.preferred_gid = decl.preferred_gid;
        }
    }

    let host_passwd = read_passwd(&host_file(paths, "/etc/passwd"))?;
    let host_group = read_group(&host_file(paths, "/etc/group"))?;
    let host_users: BTreeMap<&str, &PasswdRow> = host_passwd
        .iter()
        .map(|row| (row.name.as_str(), row))
        .collect();
    let host_groups: BTreeMap<&str, &GroupRow> = host_group
        .iter()
        .map(|row| (row.name.as_str(), row))
        .collect();
    let registry = load_registry(paths)?;

    let mut occupied_uids: BTreeSet<u32> = host_passwd.iter().map(|row| row.uid).collect();
    let mut occupied_gids: BTreeSet<u32> = host_group.iter().map(|row| row.gid).collect();
    for record in registry.users.values() {
        occupied_uids.insert(record.uid);
    }
    for record in registry.groups.values() {
        occupied_gids.insert(record.gid);
    }

    let mut resolved_groups: BTreeMap<String, ResolvedGroup> = BTreeMap::new();
    let mut old_gid_map: BTreeMap<u32, u32> = BTreeMap::new();
    for (name, decl) in &group_decls {
        if let Some(host) = host_groups.get(name.as_str()) {
            if let Some(record) = registry.groups.get(name) {
                if record.gid != host.gid {
                    bail!(
                        "host group {name} has gid {}, but Portalis recorded gid {}; refusing to overwrite it",
                        host.gid,
                        record.gid
                    );
                }
            }
            resolved_groups.insert(
                name.clone(),
                ResolvedGroup {
                    name: name.clone(),
                    gid: host.gid,
                },
            );
            continue;
        }
        let gid = if let Some(record) = registry.groups.get(name) {
            if host_groups.values().any(|host| host.gid == record.gid)
                || resolved_groups
                    .values()
                    .any(|group| group.gid == record.gid)
            {
                bail!(
                    "recorded gid {} for group {name} is now used by another account",
                    record.gid
                );
            }
            record.gid
        } else {
            allocate_id(decl.preferred_gid, &occupied_gids)?
        };
        occupied_gids.insert(gid);
        if let Some(preferred) = decl.preferred_gid {
            if preferred != gid && valid_system_id(preferred) {
                old_gid_map.insert(preferred, gid);
            }
        }
        resolved_groups.insert(
            name.clone(),
            ResolvedGroup {
                name: name.clone(),
                gid,
            },
        );
    }

    let mut resolved_users: BTreeMap<String, ResolvedUser> = BTreeMap::new();
    let mut old_uid_map: BTreeMap<u32, u32> = BTreeMap::new();
    for (name, decl) in &user_decls {
        let group_name = decl.group.clone().unwrap_or_else(|| name.clone());
        let group_gid = resolved_groups
            .get(&group_name)
            .map(|group| group.gid)
            .unwrap_or_else(|| {
                group_decls
                    .get(&group_name)
                    .and_then(|group| group.preferred_gid)
                    .unwrap_or(0)
            });
        if host_users.contains_key(name.as_str()) {
            let host = host_users[name.as_str()];
            if let Some(record) = registry.users.get(name) {
                if record.uid != host.uid || record.gid != host.gid {
                    bail!(
                        "host account {name} has uid:gid {}:{}, but Portalis recorded {}:{}; refusing to overwrite it",
                        host.uid,
                        host.gid,
                        record.uid,
                        record.gid
                    );
                }
            }
            if let Some(preferred) = decl.preferred_uid {
                if preferred != host.uid {
                    old_uid_map.insert(preferred, host.uid);
                }
            }
            if let Some(preferred_gid) = decl.preferred_gid {
                if preferred_gid != host.gid {
                    old_gid_map.insert(preferred_gid, host.gid);
                }
            }
            resolved_users.insert(
                name.clone(),
                ResolvedUser {
                    name: name.clone(),
                    uid: host.uid,
                    gid: host.gid,
                    gecos: decl
                        .gecos
                        .clone()
                        .unwrap_or_else(|| safe_gecos(&host.gecos)),
                    home: decl.home.clone().unwrap_or_else(|| {
                        safe_home(&host.home).unwrap_or_else(|_| "/nonexistent".into())
                    }),
                    shell: decl
                        .shell
                        .clone()
                        .unwrap_or_else(|| safe_shell(&host.shell)),
                },
            );
            continue;
        }
        let uid = if let Some(record) = registry.users.get(name) {
            if host_users.values().any(|user| user.uid == record.uid)
                || resolved_users.values().any(|user| user.uid == record.uid)
            {
                bail!(
                    "recorded uid {} for account {name} is now used by another account",
                    record.uid
                );
            }
            record.uid
        } else {
            allocate_id(decl.preferred_uid, &occupied_uids)?
        };
        occupied_uids.insert(uid);
        if let Some(preferred) = decl.preferred_uid {
            if preferred != uid && valid_system_id(preferred) {
                old_uid_map.insert(preferred, uid);
            }
        }
        if let Some(preferred_gid) = decl.preferred_gid {
            if preferred_gid != group_gid && valid_system_id(preferred_gid) {
                old_gid_map.insert(preferred_gid, group_gid);
            }
        }
        resolved_users.insert(
            name.clone(),
            ResolvedUser {
                name: name.clone(),
                uid,
                gid: group_gid,
                gecos: decl.gecos.clone().unwrap_or_else(|| "-".into()),
                home: decl.home.clone().unwrap_or_else(|| "/nonexistent".into()),
                shell: decl
                    .shell
                    .clone()
                    .unwrap_or_else(|| "/usr/sbin/nologin".into()),
            },
        );
    }

    let mut passwd_rewrites: BTreeMap<String, (u32, u32)> = BTreeMap::new();
    for (name, user) in &resolved_users {
        passwd_rewrites.insert(name.clone(), (user.uid, user.gid));
    }
    let mut group_rewrites: BTreeMap<String, (u32, u32)> = BTreeMap::new();
    for (name, group) in &resolved_groups {
        group_rewrites.insert(name.clone(), (group.gid, group.gid));
    }
    rewrite_file_fields(store_root, "etc/passwd", &passwd_rewrites, false)?;
    rewrite_file_fields(store_root, "etc/group", &group_rewrites, true)?;
    chown_store_tree(store_root, &old_uid_map, &old_gid_map)?;

    Ok(PreparedAccounts {
        store_id: store_id.to_string(),
        users: resolved_users.into_values().collect(),
        groups: resolved_groups.into_values().collect(),
    })
}

fn verify_host_identity(
    paths: &Paths,
    groups: &[ResolvedGroup],
    users: &[ResolvedUser],
) -> Result<()> {
    let host_group = read_group(&host_file(paths, "/etc/group"))?;
    for group in groups {
        let Some(row) = host_group.iter().find(|row| row.name == group.name) else {
            bail!("host group {} was not created", group.name);
        };
        if row.gid != group.gid {
            bail!(
                "host group {} has gid {}, expected {}",
                group.name,
                row.gid,
                group.gid
            );
        }
    }
    let host_passwd = read_passwd(&host_file(paths, "/etc/passwd"))?;
    for user in users {
        let Some(row) = host_passwd.iter().find(|row| row.name == user.name) else {
            bail!("host account {} was not created", user.name);
        };
        if row.uid != user.uid || row.gid != user.gid {
            bail!(
                "host account {} has uid:gid {}:{}, expected {}:{}",
                user.name,
                row.uid,
                row.gid,
                user.uid,
                user.gid
            );
        }
    }
    Ok(())
}

pub(crate) fn apply_store_accounts(paths: &Paths, prepared: &PreparedAccounts) -> Result<()> {
    if prepared.is_empty() {
        return Ok(());
    }
    let mut registry = load_registry(paths)?;
    for group in &prepared.groups {
        let record = registry
            .groups
            .entry(group.name.clone())
            .or_insert(GroupRecord {
                gid: group.gid,
                stores: BTreeSet::new(),
            });
        record.gid = group.gid;
        record.stores.insert(prepared.store_id.clone());
    }
    for user in &prepared.users {
        let record = registry
            .users
            .entry(user.name.clone())
            .or_insert(AccountRecord {
                uid: user.uid,
                gid: user.gid,
                gecos: user.gecos.clone(),
                home: user.home.clone(),
                shell: user.shell.clone(),
                stores: BTreeSet::new(),
            });
        record.uid = user.uid;
        record.gid = user.gid;
        record.gecos = user.gecos.clone();
        record.home = user.home.clone();
        record.shell = user.shell.clone();
        record.stores.insert(prepared.store_id.clone());
    }
    let previous_config = fs::read(sysusers_path(paths)).ok();
    let dropin_path = host_file(paths, SYSUSERS_DROPIN);
    let previous_dropin = fs::read(&dropin_path).ok();
    let applied = write_sysusers_config(paths, &registry)
        .and_then(|_| run_sysusers(paths))
        .and_then(|_| verify_host_identity(paths, &prepared.groups, &prepared.users));
    if let Err(error) = applied {
        match previous_config {
            Some(bytes) => {
                let _ = write_host_file_atomic(paths, &sysusers_path(paths), &bytes);
            }
            None => {
                let _ = fs::remove_file(sysusers_path(paths));
            }
        }
        match previous_dropin {
            Some(bytes) => {
                let _ = write_host_file_atomic(paths, &dropin_path, &bytes);
            }
            None => {
                let _ = fs::remove_file(&dropin_path);
            }
        }
        return Err(error);
    }
    write_registry(paths, &registry)?;
    Ok(())
}

pub(crate) fn release_store_accounts(paths: &Paths, store_id: &str) -> Result<()> {
    let path = registry_path(paths);
    if !path.exists() {
        return Ok(());
    }
    let mut registry = load_registry(paths)?;
    let mut changed = false;
    for record in registry.users.values_mut() {
        if record.stores.remove(store_id) {
            changed = true;
        }
    }
    for record in registry.groups.values_mut() {
        if record.stores.remove(store_id) {
            changed = true;
        }
    }
    if !changed {
        return Ok(());
    }
    write_registry(paths, &registry)?;
    write_sysusers_config(paths, &registry)?;
    Ok(())
}

#[cfg(test)]
mod tests;
