//! Parsing and validating an in-memory build configuration.
use anyhow::{bail, Result};

use super::*;

impl Recipe {
    pub fn parse(text: &str) -> Result<Self> {
        let conf = crate::util::Conf::parse(text)?;
        for key in conf.keys() {
            if !known_key(key) {
                bail!("unknown key {key}");
            }
        }
        Ok(Recipe {
            package: PackageInfo {
                name: conf.require("package.name")?,
                version: conf.require("package.version")?,
                description: conf.get("package.description").unwrap_or_default(),
                depends: conf.list("package.depends"),
            },
            source: Source {
                kind: conf.get("source.kind").unwrap_or_else(|| "source".into()),
                file: conf.require("source.file")?,
                sha256: conf.require("source.sha256")?,
                dir: conf.get("source.dir").unwrap_or_default(),
            },
            build: Build {
                system: conf
                    .get("build.system")
                    .unwrap_or_else(|| crate::paths::DEFAULT_BUILD_SYSTEM.into()),
                args: conf.list("build.args"),
            },
            install: Install {
                prefix: conf
                    .get("install.prefix")
                    .unwrap_or_else(|| crate::paths::DEFAULT_PREFIX.into()),
                setuid: conf.list("install.setuid"),
                setgid: conf.list("install.setgid"),
            },
        })
    }

    pub fn validate(&self) -> Result<()> {
        validate_names(self)?;
        validate_cargo_args(self)?;
        validate_prefix(self)?;
        validate_paths(self)?;
        validate_kinds(self)
    }
}

fn validate_names(recipe: &Recipe) -> Result<()> {
    if recipe.package.name.is_empty() || recipe.package.version.is_empty() {
        bail!("recipe needs package.name and package.version");
    }
    for (label, value) in [
        ("package.name", recipe.package.name.as_str()),
        ("package.version", recipe.package.version.as_str()),
    ] {
        if label == "package.name" && !crate::recipe::valid_package_name(value) {
            bail!("{label} contains unsafe characters: {value}");
        }
        if value.contains('/')
            || has_parent_component(value)
            || value.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            bail!("{label} contains unsafe characters: {value}");
        }
    }
    if recipe.source.file.is_empty()
        || recipe.source.file.contains('/')
        || has_parent_component(&recipe.source.file)
    {
        bail!("source.file must be a plain archive file name");
    }
    if recipe.source.dir.starts_with('/')
        || has_parent_component(&recipe.source.dir)
        || recipe.source.dir.chars().any(|c| c.is_control())
    {
        bail!("source.dir must be a relative path without '..'");
    }
    for dependency in &recipe.package.depends {
        if dependency.is_empty()
            || dependency.contains('/')
            || has_parent_component(dependency)
            || dependency
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            bail!("package.depends holds an unsafe package name: {dependency:?}");
        }
    }
    Ok(())
}

fn is_hex_digest(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

fn validate_cargo_args(recipe: &Recipe) -> Result<()> {
    if recipe.build.system != "cargo" {
        return Ok(());
    }
    // one flag per entry; value flags carry their value after '='
    const VALUE_FLAGS: [&str; 4] = ["--features", "-F", "--target", "--config"];
    for argument in &recipe.build.args {
        if argument.chars().any(char::is_whitespace) {
            bail!(
                "build.args for a cargo recipe holds one flag per entry, and {argument:?} contains whitespace"
            );
        }
        if !argument.starts_with('-') {
            bail!(
                "build.args for a cargo recipe holds flags only; {argument:?} is a bare value (write --features={argument})"
            );
        }
        if argument.starts_with("-F") && !argument.starts_with("-F=") {
            bail!(
                "build.args for a cargo recipe must pass -F with '=', e.g. -F=extra; {argument:?} would be dropped before cargo install"
            );
        }
        if VALUE_FLAGS.contains(&argument.as_str()) {
            bail!(
                "build.args for a cargo recipe must pass {argument} with '=', e.g. {argument}=value; a separate entry would be dropped before cargo install"
            );
        }
    }
    Ok(())
}

fn validate_prefix(recipe: &Recipe) -> Result<()> {
    if !recipe.install.prefix.starts_with('/') || has_parent_component(&recipe.install.prefix) {
        bail!("install.prefix must be an absolute path without '..'");
    }
    if recipe
        .install
        .prefix
        .chars()
        .any(|character| character.is_control() || character.is_whitespace())
    {
        bail!("install.prefix may not contain whitespace or control characters");
    }
    Ok(())
}

/// True when a path names a parent directory component.
fn has_parent_component(value: &str) -> bool {
    value.split('/').any(|part| part == "..")
}

fn validate_paths(recipe: &Recipe) -> Result<()> {
    for path in &recipe.install.setuid {
        if path.is_empty() || path.starts_with('/') || has_parent_component(path) {
            bail!("install.setuid entries must be relative paths without '..'");
        }
    }
    for entry in &recipe.install.setgid {
        let (path, group) = entry.split_once(':').ok_or_else(|| {
            anyhow::anyhow!("install.setgid entry {entry} must name a group as path:group")
        })?;
        if path.is_empty() || path.starts_with('/') || has_parent_component(path) {
            bail!("install.setgid entries must be relative paths without '..'");
        }
        if group.is_empty() {
            bail!("install.setgid groups must not be empty");
        }
        if group.chars().all(|c| c.is_ascii_digit()) {
            if group.parse::<u32>().is_err() {
                bail!("install.setgid gid {group} does not fit in 32 bits");
            }
        } else if !usable_group_name(group) {
            bail!("install.setgid group {group} is not a usable group name");
        }
    }
    Ok(())
}

fn validate_kinds(recipe: &Recipe) -> Result<()> {
    if recipe.source.sha256.len() != 64 || !is_hex_digest(&recipe.source.sha256) {
        bail!("source.sha256 must be a 64 character hex digest");
    }
    match recipe.source.kind.as_str() {
        "source" | "binary" => {}
        other => bail!("unknown source.kind '{other}'"),
    }
    match recipe.build.system.as_str() {
        "autotools" | "meson" | "cargo" | "cmake" | "python" | "go" | "custom" => {}
        other => bail!("unknown build.system '{other}'"),
    }
    Ok(())
}

#[cfg(test)]
mod tests;
