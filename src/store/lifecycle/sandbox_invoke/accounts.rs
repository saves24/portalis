use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;

use super::super::ownership::{
    apply_ownership, ensure_stage_parent_confined, identity_database, resolve_ownership,
};
use super::super::sandbox::Sandbox;

impl Sandbox {
    pub(crate) fn apply_recorded_accounts(&mut self) -> Result<()> {
        use std::io::Write as _;

        fn valid_name(value: &str) -> bool {
            !value.is_empty()
                && value.len() <= 32
                && !value.starts_with('-')
                && value != "."
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        }

        fn valid_path(value: &str) -> bool {
            value.starts_with('/')
                && !value.chars().any(|c| c.is_control() || c.is_whitespace())
                && !value.contains('"')
                && !value.contains('\\')
                && !value.split('/').any(|part| part == "..")
        }

        fn parse_id(value: &str, label: &str) -> Result<u32> {
            let id: u32 = value.parse().ok().ok_or_else(|| {
                anyhow::anyhow!("invalid {label} in lifecycle account log: {value:?}")
            })?;
            if id == 0 || id >= 65535 {
                bail!("invalid {label} in lifecycle account log: {id}");
            }
            Ok(id)
        }

        let path = self.runlog.join("accounts.log");
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
        };
        if text.trim().is_empty() {
            return Ok(());
        }

        let mut groups: std::collections::BTreeMap<String, u32> = std::collections::BTreeMap::new();
        let mut users: std::collections::BTreeMap<String, (u32, u32, String, String, String)> =
            std::collections::BTreeMap::new();
        for line in text.lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                ["group", name, gid] => {
                    if !valid_name(name) {
                        bail!("invalid group name in lifecycle account log: {name:?}");
                    }
                    let gid = parse_id(gid, "gid")?;
                    if let Some(existing) = groups.insert((*name).to_string(), gid) {
                        if existing != gid {
                            bail!("conflicting gid for group {name}: {existing} vs {gid}");
                        }
                    }
                }
                ["user", name, uid, gid, group, home, shell] => {
                    if !valid_name(name) || !valid_name(group) {
                        bail!("invalid user or group name in lifecycle account log");
                    }
                    let uid = parse_id(uid, "uid")?;
                    let gid = parse_id(gid, "gid")?;
                    if !valid_path(home) || !valid_path(shell) {
                        bail!("invalid home or shell in lifecycle account log for {name}");
                    }
                    let record = (
                        uid,
                        gid,
                        (*group).to_string(),
                        (*home).to_string(),
                        (*shell).to_string(),
                    );
                    if let Some(existing) = users.insert((*name).to_string(), record) {
                        if existing
                            != (
                                uid,
                                gid,
                                (*group).to_string(),
                                (*home).to_string(),
                                (*shell).to_string(),
                            )
                        {
                            bail!("conflicting account record for {name}");
                        }
                    }
                }
                _ => bail!("invalid lifecycle account log line: {line:?}"),
            }
        }

        let host_passwd = fs::read_to_string("/etc/passwd").context("reading host /etc/passwd")?;
        let host_group = fs::read_to_string("/etc/group").context("reading host /etc/group")?;
        let lookup = |entries: &str, name: &str, index: usize| -> Option<u32> {
            super::super::ownership::lookup_id(entries, name, index)
        };

        let mut rules = std::collections::BTreeSet::new();
        for (name, gid) in &groups {
            match lookup(&host_group, name, 2) {
                Some(actual) if actual == *gid => {}
                Some(actual) => {
                    bail!("host group {name} has gid {actual}, expected {gid}");
                }
                None => {
                    rules.insert(format!("g {name} {gid}"));
                }
            }
        }
        for (name, (uid, gid, group, home, shell)) in &users {
            if !groups.contains_key(group) {
                bail!("lifecycle account {name} references undeclared group {group}");
            }
            match lookup(&host_passwd, name, 2) {
                Some(actual) if actual == *uid => {
                    let actual_gid = super::super::ownership::lookup_id(&host_passwd, name, 3)
                        .ok_or_else(|| anyhow::anyhow!("host user {name} has no gid"))?;
                    if actual_gid != *gid {
                        bail!("host user {name} has gid {actual_gid}, expected {gid}");
                    }
                }
                Some(actual) => {
                    bail!("host user {name} has uid {actual}, expected {uid}");
                }
                None => {
                    rules.insert(format!("u {name} {uid}:{group} \"{name}\" {home} {shell}"));
                }
            }
        }

        if !rules.is_empty() {
            let mut rule_file = tempfile::NamedTempFile::new_in(self._work.path())?;
            for rule in &rules {
                writeln!(rule_file, "{rule}")?;
            }
            rule_file.flush()?;
            let Some(tool) = crate::util::trusted_program("systemd-sysusers") else {
                bail!("systemd-sysusers is not available; cannot create lifecycle accounts");
            };
            let output = Command::new(tool)
                .arg(rule_file.path())
                .output()
                .context("running systemd-sysusers for lifecycle accounts")?;
            if !output.status.success() {
                bail!(
                    "systemd-sysusers failed for lifecycle accounts: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
            drop(rule_file);
            let host_passwd =
                fs::read_to_string("/etc/passwd").context("reading host /etc/passwd")?;
            let host_group = fs::read_to_string("/etc/group").context("reading host /etc/group")?;
            for (name, gid) in &groups {
                if lookup(&host_group, name, 2) != Some(*gid) {
                    bail!("host group {name} was not created with gid {gid}");
                }
            }
            for (name, (uid, gid, _, _, _)) in &users {
                if lookup(&host_passwd, name, 2) != Some(*uid)
                    || lookup(&host_passwd, name, 3) != Some(*gid)
                {
                    bail!("host user {name} was not created with uid {uid} and gid {gid}");
                }
            }
        }
        Ok(())
    }

    pub(crate) fn apply_recorded_ownership(&mut self) -> Result<()> {
        let path = self.runlog.join("ownership.log");
        let text = fs::read_to_string(&path).unwrap_or_default();
        if text.trim().is_empty() {
            return Ok(());
        }
        let passwd = identity_database(&self.stage_root, "etc/passwd", "/etc/passwd")?;
        let group = identity_database(&self.stage_root, "etc/group", "/etc/group")?;
        for line in text.lines() {
            let mut parts = line.splitn(4, '\t');
            let action = parts.next().unwrap_or("");
            let recursive = parts.next() == Some("1");
            let spec = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            if target.is_empty()
                || !target.starts_with('/')
                || target.chars().any(char::is_control)
                || target.split('/').any(|part| part == "..")
            {
                anyhow::bail!("package script requested an invalid chown path: {target:?}");
            }
            let destination = self.stage_root.join(target.trim_start_matches('/'));
            if fs::symlink_metadata(&destination).is_err() {
                continue;
            }
            ensure_stage_parent_confined(&self.stage_root, &destination)?;
            let (uid, gid) = resolve_ownership(action, spec, &passwd, &group)?;
            apply_ownership(&destination, uid, gid, recursive)?;
        }
        fs::write(&path, b"")?;
        Ok(())
    }

    pub(crate) fn take_service_actions(&mut self) -> Vec<String> {
        let path = self.runlog.join("service-actions.log");
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            return self.service_actions.clone();
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return self.service_actions.clone();
        }
        if let Ok(text) = fs::read_to_string(&path) {
            let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
            self.service_actions.append(&mut lines);
            if let Ok(file) = fs::OpenOptions::new()
                .write(true)
                .truncate(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&path)
            {
                let _ = file.set_len(0);
            }
        }
        self.service_actions.clone()
    }
}
