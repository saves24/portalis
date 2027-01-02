//! DpkgHost query implementation.

use super::*;

impl HostIndex for DpkgHost {
    fn package(
        &self,
        name: &str,
        constraint: Option<&VersionConstraint>,
    ) -> Result<Option<HostPackage>> {
        let cache_key = format!("{name}|{constraint:?}");
        if let Some(cached) = dpkg_cache()
            .lock()
            .map_err(|_| anyhow::anyhow!("dpkg host cache is poisoned"))?
            .packages
            .get(&cache_key)
            .cloned()
        {
            return Ok(cached);
        }
        let result: Result<Option<HostPackage>> = (|| {
            crate::store::depends::validate_package(name)?;
            let architecture = name.split_once(':').map(|(_, arch)| arch);
            let query_name = match architecture {
                Some("native") | Some("any") => crate::store::depends::base_package_name(name),
                _ => name,
            };
            let status = Self::query(
                "dpkg-query",
                &[
                    "-W",
                    "-f=${binary:Package}\\t${Architecture}\\t${Status}\\t${Version}\\n",
                    "--",
                    query_name,
                ],
            )?;
            if !status.status.success() {
                let stderr = String::from_utf8_lossy(&status.stderr);
                if status.status.code() == Some(1) && stderr.contains("no packages found") {
                    return match self.virtual_provider(name, constraint)? {
                        Some(package) => self.package(&package, None),
                        None => Ok(None),
                    };
                }
                bail!("dpkg-query -W failed for {name}: {}", stderr.trim());
            }
            let native_architecture = self.architecture()?;
            let selected_architecture = match architecture {
                Some("native") => Some(native_architecture.as_str()),
                other => other,
            };
            let Some((binary_name, selected_arch, version)) = select_installed(
                &String::from_utf8_lossy(&status.stdout),
                selected_architecture,
                &native_architecture,
            ) else {
                return match self.virtual_provider(name, constraint)? {
                    Some(package) => self.package(&package, None),
                    None => Ok(None),
                };
            };
            validate_debian_version(&version)?;
            if let Some(constraint) = constraint {
                if !version_matches(&version, constraint)? {
                    return Ok(None);
                }
            }
            let package_spec = binary_name.clone();
            let depends = Self::dependencies(&package_spec)?;
            let files = Self::query("dpkg-query", &["-L", "--", &package_spec])?;
            if !files.status.success() {
                bail!(
                    "dpkg-query -L failed for {package_spec}: {}",
                    String::from_utf8_lossy(&files.stderr).trim()
                );
            }
            let mut paths = Vec::new();
            for line in String::from_utf8_lossy(&files.stdout).lines() {
                if line.starts_with('/') {
                    paths.push(PathBuf::from(line));
                }
            }
            Ok(Some(HostPackage {
                root: None,
                name: if architecture.is_some() {
                    format!(
                        "{}:{selected_arch}",
                        crate::store::depends::base_package_name(name)
                    )
                } else {
                    binary_name.to_string()
                },
                version,
                depends,
                files: paths,
            }))
        })();
        if let Ok(ref value) = result {
            if let Ok(mut cache) = dpkg_cache().lock() {
                cache.packages.insert(cache_key, value.clone());
            }
        }
        result
    }

    fn file_owner(&self, path: &Path) -> Result<Option<String>> {
        let text = path.to_string_lossy().to_string();
        if let Some(cached) = dpkg_cache()
            .lock()
            .map_err(|_| anyhow::anyhow!("dpkg host cache is poisoned"))?
            .owners
            .get(&text)
            .cloned()
        {
            return Ok(cached);
        }
        let result: Result<Option<String>> = (|| {
            if crate::util::trusted_program("dpkg-query").is_none() {
                return Ok(None);
            }
            let output = Self::query("dpkg-query", &["-S", "--", &text])?;
            if !output.status.success() {
                return Ok(None);
            }
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let Some((package, _)) = line.split_once(": ") else {
                    continue;
                };
                let name = crate::store::depends::base_package_name(package).trim();
                if !name.is_empty()
                    && !name.contains(' ')
                    && crate::store::depends::validate_package(name).is_ok()
                {
                    return Ok(Some(name.to_string()));
                }
            }
            Ok(None)
        })();
        if let Ok(ref value) = result {
            if let Ok(mut cache) = dpkg_cache().lock() {
                cache.owners.insert(text, value.clone());
            }
        }
        result
    }

    fn architecture(&self) -> Result<String> {
        if let Some(cached) = dpkg_architecture_cache().get() {
            return Ok(cached.clone());
        }
        let output = Self::query("dpkg", &["--print-architecture"])?;
        if !output.status.success() {
            bail!(
                "dpkg --print-architecture failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let architecture = String::from_utf8(output.stdout)
            .context("dpkg --print-architecture returned non-UTF-8 output")?
            .trim()
            .to_string();
        let _ = dpkg_architecture_cache().set(architecture.clone());
        Ok(architecture)
    }
}
