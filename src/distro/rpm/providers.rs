//! RPM provider resolution via dnf.

use anyhow::{Context, Result};
use std::process::Command;

pub(crate) fn installed_provider(requirement: &str) -> Option<String> {
    let path = crate::util::trusted_program("rpm")?;
    let output = Command::new(path)
        .env_clear()
        .env("LC_ALL", "C")
        .args([
            "-q",
            "--qf",
            "%{NAME}\n",
            "--whatprovides",
            "--",
            requirement,
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let name = line.trim();
        if crate::recipe::PackageName::parse(name).is_ok() {
            return Some(name.to_string());
        }
    }
    None
}

pub(crate) fn dnf_program() -> Option<&'static str> {
    ["dnf", "dnf5", "dnf-3"]
        .into_iter()
        .find(|name| crate::util::trusted_program(name).is_some())
}

pub(crate) fn resolve_providers(
    requirements: &[String],
) -> Result<std::collections::BTreeMap<String, String>> {
    let mut providers = std::collections::BTreeMap::new();
    if requirements.is_empty() {
        return Ok(providers);
    }
    let mut missing = Vec::new();
    for requirement in requirements {
        if let Some(provider) = installed_provider(requirement) {
            providers.insert(requirement.clone(), provider);
        } else {
            missing.push(requirement.clone());
        }
    }
    if missing.is_empty() {
        return Ok(providers);
    }
    let Some(program) = dnf_program() else {
        return Ok(providers);
    };
    let Some(path) = crate::util::trusted_program(program) else {
        return Ok(providers);
    };
    let mut arguments = vec!["-q".to_string(), "repoquery".to_string()];
    for requirement in &missing {
        arguments.push("--whatprovides".to_string());
        arguments.push(requirement.clone());
    }
    arguments.push("--queryformat".to_string());
    arguments.push("%{name}\t%{provides}\n".to_string());
    let output = Command::new(path)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .args(&arguments)
        .output()
        .with_context(|| "resolving RPM capability providers")?;
    if !output.status.success() {
        return Ok(providers);
    }
    let mut current: Option<String> = None;
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let (name, rest) = if let Some((name, rest)) = line.split_once("\\t") {
            (Some(name.trim()), Some(rest))
        } else if let Some((name, rest)) = line.split_once('\t') {
            (Some(name.trim()), Some(rest))
        } else {
            (None, None)
        };
        if let Some(name) = name {
            if crate::recipe::PackageName::parse(name).is_ok() {
                current = Some(name.to_string());
            } else {
                current = None;
            }
        }
        let Some(provider) = current.as_ref() else {
            continue;
        };
        let text = rest.unwrap_or(line);
        for token in text.split_whitespace() {
            let token = token.trim_end_matches(',');
            if token.starts_with('/') || token.contains('(') {
                providers
                    .entry(token.to_string())
                    .or_insert_with(|| provider.clone());
            }
        }
    }
    Ok(providers)
}

pub(crate) fn resolve_provider(requirement: &str) -> Result<Option<String>> {
    if let Some(provider) = installed_provider(requirement) {
        return Ok(Some(provider));
    }
    let Some(program) = dnf_program() else {
        return Ok(None);
    };
    let Some(path) = crate::util::trusted_program(program) else {
        return Ok(None);
    };
    let output = Command::new(path)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .args([
            "-q",
            "repoquery",
            "--whatprovides",
            requirement,
            "--queryformat",
            "%{name}\n",
        ])
        .output()
        .with_context(|| format!("resolving RPM requirement {requirement}"))?;
    if !output.status.success() {
        return Ok(None);
    }
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let name = line.trim();
        if crate::recipe::PackageName::parse(name).is_ok() {
            return Ok(Some(name.to_string()));
        }
    }
    Ok(None)
}
