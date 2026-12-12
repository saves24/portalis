use anyhow::{Context, Result};
use std::path::Path;

use super::deb::deb_control;
use super::naming::{
    leaf, marker_rank, one_line, source_marker, split_deb_name, split_name, suffix_of,
};
use super::{Derived, TempGuard};
use crate::distro::deb::{ar_member, DATA_MEMBERS};
use crate::recipe::Recipe;

impl Derived {
    /// Releases the temporary payload after resolve has decided not to use it.
    pub(crate) fn discard(self) {
        if self.temporary {
            let _ = std::fs::remove_file(&self.payload);
        }
        let _ = std::fs::remove_dir_all(&self.work);
    }
}

/// Builds the origin line for an imported package.
fn origin_text(
    archive: &Path,
    file_name: &str,
    payload: &Path,
    sha: &str,
    temporary: bool,
) -> Result<String> {
    if !temporary {
        return Ok(format!("imported from {file_name}"));
    }
    let archive_sha = crate::util::sha256_file(archive)
        .with_context(|| format!("hashing {}", archive.display()))?;
    Ok(format!(
        "imported from {file_name} (archive {}, payload {}, payload {})",
        &archive_sha[..12],
        leaf(payload),
        &sha[..12]
    ))
}

fn refuse_privileged(
    file_name: &str,
    setuid: &[String],
    setgid: &[String],
    keep_privileged: bool,
) -> Result<()> {
    if setuid.is_empty() && setgid.is_empty() {
        return Ok(());
    }
    if !keep_privileged {
        anyhow::bail!(
            "{file_name} carries privileged files; run `moirse config set` and install from the written declaration, or set PORTALIS_KEEP_PRIVILEGED=1"
        );
    }
    let mut listed: Vec<String> = setuid.iter().chain(setgid.iter()).cloned().collect();
    listed.sort();
    listed.dedup();
    eprintln!(
        "note: {file_name} carries privileged files ({}); recording them in the recipe",
        listed.join(", ")
    );
    Ok(())
}

/// Builds the recipe a prebuilt package needs: no build steps, rooted at `/`.
fn derived_recipe(
    name: &str,
    version: &str,
    origin: &str,
    file_name: &str,
    sha: &str,
    setuid: &[String],
    setgid: &[String],
) -> Result<Recipe> {
    one_line("the package origin", origin)?;
    let mut text = format!(
        "package.name = {name}\n\
         package.version = {version}\n\
         package.description = {origin}\n\
         source.kind = binary\n\
         source.file = {file_name}\n\
         source.sha256 = {sha}\n\
         build.system = custom\n\
         install.prefix = /\n"
    );
    if !setuid.is_empty() {
        text.push_str(&format!("install.setuid = {}\n", setuid.join(", ")));
    }
    if !setgid.is_empty() {
        text.push_str(&format!("install.setgid = {}\n", setgid.join(", ")));
    }
    if !setuid.is_empty() || !setgid.is_empty() {
        one_line("the package name", name)?;
    }
    let recipe =
        Recipe::parse(&text).with_context(|| format!("building a recipe for {file_name}"))?;
    recipe.validate()?;
    Ok(recipe)
}

pub(crate) fn prebuilt_recipe_text(
    derived: &Derived,
    file_name: &str,
    archive_sha256: &str,
) -> String {
    let package = &derived.recipe.package;
    let install = &derived.recipe.install;
    let mut text = format!(
        "# Generated automatically by moirse install from {file_name} (prebuilt package).\n\
         # source.sha256 is the archive pin; the payload digest is verified separately.\n\
         package.name = {name}\n\
         package.version = {version}\n\
         source.kind = binary\n\
         source.file = {file_name}\n\
         source.sha256 = {archive_sha256}\n\
         build.system = custom\n\
         install.prefix = /\n",
        name = package.name,
        version = package.version,
    );
    if !install.setuid.is_empty() {
        text.push_str(&format!("install.setuid = {}\n", install.setuid.join(", ")));
    }
    if !install.setgid.is_empty() {
        text.push_str(&format!("install.setgid = {}\n", install.setgid.join(", ")));
    }
    text
}

pub(crate) fn for_archive(archive: &Path, keep_privileged: bool) -> Result<Derived> {
    let file_name = archive
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} has no file name", archive.display()))?
        .to_string_lossy()
        .to_string();
    one_line("the file name", &file_name)?;
    let suffix = suffix_of(&file_name).ok_or_else(|| {
        anyhow::anyhow!(
            "{file_name} is not something this can import; use a tar archive or a .deb \
             (an rpm or .run package has to be converted to a tar first)"
        )
    })?;
    let stem = file_name.trim_end_matches(suffix);
    // every temporary file made below is registered here before it exists
    let work = crate::util::private_dir()?;
    let creds = crate::stage::unpack_user();
    let mut cleanup = TempGuard::default();
    cleanup.keep_dir(work.clone());
    let (mut payload, from_member, control) = if suffix == ".deb" {
        let control = deb_control(archive, &work)?;
        let (payload, _) = ar_member(archive, &DATA_MEMBERS, &work)?
            .ok_or_else(|| anyhow::anyhow!("{} holds no data.tar member", archive.display()))?;
        cleanup.keep(payload.clone());
        (payload, true, control)
    } else {
        (archive.to_path_buf(), false, None)
    };
    // One decompression serves both the mode scan and the unpack: the payload
    // is expanded once into a plain tar, which both read.
    let mut temporary = from_member;
    let expanded = work.join(format!("{file_name}.tar"));
    {
        let mut file = std::fs::File::open(&payload)
            .with_context(|| format!("opening {}", payload.display()))?;
        if crate::archive::decompress_to(&mut file, &expanded, creds)? {
            if from_member {
                cleanup.keep(payload.clone());
            }
            payload = expanded;
            temporary = true;
        }
    }
    let parsed = control.or_else(|| {
        if suffix == ".deb" {
            split_deb_name(stem)
        } else {
            split_name(stem)
        }
    });
    // the caller takes over the payload on success; anything registered in the
    // guard goes when this returns early
    let scan = privileged_modes(&payload, creds)?;
    if scan.release_bundle {
        return Err(anyhow::anyhow!(
            "this looks like the Portalis release bundle, not a package archive;\n  \
             run install.sh to install Portalis, or add a .port recipe and a package layout"
        ));
    }
    let (name, version) = match parsed {
        Some(pair) => pair,
        None if scan.source_like.is_some() => {
            let name = super::naming::source_name(stem).ok_or_else(|| {
                anyhow::anyhow!(
                    "cannot read a package name from {file_name}; rename it to <name>.tar.zst or <name>-<version>.tar.gz"
                )
            })?;
            (name, "0".to_string())
        }
        None => {
            return Err(anyhow::anyhow!(
                "cannot read a package name and version from {file_name};\n  \
                 check whether a matching .port recipe exists and its source.file matches this file name,\n  \
                 or rename it to <name>-<version>-<arch>.tar.zst or <name>_<version>_<arch>.deb \
                 (for example thing-1.2.0-x86_64.tar.zst)"
            ));
        }
    };
    refuse_privileged(&file_name, &scan.setuid, &scan.setgid, keep_privileged)?;
    let sha = crate::util::sha256_file(&payload)
        .with_context(|| format!("hashing {}", payload.display()))?;
    let origin = origin_text(archive, &file_name, &payload, &sha, temporary)?;
    let recipe = derived_recipe(
        &name,
        &version,
        &origin,
        &file_name,
        &sha,
        &scan.setuid,
        &scan.setgid,
    )?;
    cleanup.disarm();
    Ok(Derived {
        recipe,
        payload,
        temporary,
        work,
        source_like: scan.source_like,
    })
}

struct ArchiveScan {
    setuid: Vec<String>,
    setgid: Vec<String>,
    source_like: Option<String>,
    release_bundle: bool,
}

fn privileged_modes(payload: &Path, creds: Option<(u32, u32)>) -> Result<ArchiveScan> {
    let mut file =
        std::fs::File::open(payload).with_context(|| format!("opening {}", payload.display()))?;
    let mut setuid = Vec::new();
    let mut setgid = Vec::new();
    let mut source_like: Option<String> = None;
    let mut release_bundle = [false; 4];
    for member in crate::archive::member_modes(&mut file, creds)? {
        let relative = member
            .path
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        match relative.as_str() {
            "portalis" => release_bundle[0] = true,
            "install.sh" => release_bundle[1] = true,
            "LICENSE" => release_bundle[2] = true,
            "release.pub" => release_bundle[3] = true,
            _ => {}
        }
        if let Some(marker) = source_marker(&relative) {
            let replace = source_like
                .as_deref()
                .map(|current| marker_rank(marker) > marker_rank(current))
                .unwrap_or(true);
            if replace {
                source_like = Some(marker.to_string());
            }
        }
        let privileged = member.mode & 0o6000 != 0;
        if privileged {
            one_line("a privileged path", &relative)?;
            if relative.contains('#') || relative.contains('"') || relative.contains('\'') {
                return Err(anyhow::anyhow!(
                    "{relative} carries a character a recipe cannot express"
                ));
            }
        }
        if member.mode & 0o4000 != 0 {
            if relative.contains(',') {
                return Err(anyhow::anyhow!(
                    "{relative} carries a comma, which install.setuid cannot express"
                ));
            }
            setuid.push(relative.clone());
        }
        if member.mode & 0o2000 != 0 {
            // the group the archive names, not root: a setgid program runs with
            // the group it was built for (tty, shadow, crontab)
            if relative.contains(':') {
                return Err(anyhow::anyhow!(
                    "{relative} carries setgid but its name contains ':', which install.setgid cannot express"
                ));
            }
            let group = match member.gname {
                Some(name) if crate::recipe::usable_group_name(&name) => name,
                Some(name) => {
                    return Err(anyhow::anyhow!(
                        "{relative} carries setgid but its header names the group {name}, which install.setgid cannot carry"
                    ));
                }
                None => member.gid.map(|gid| gid.to_string()).ok_or_else(|| {
                    anyhow::anyhow!(
                        "{relative} carries setgid but its header names no group this recipe can use"
                    )
                })
                .inspect(|gid| {
                    eprintln!(
                        "note: {relative} carries setgid but its header names no group; recording gid {gid}"
                    );
                })?,
            };
            setgid.push(format!("{relative}:{group}"));
        }
    }
    Ok(ArchiveScan {
        setuid,
        setgid,
        source_like,
        release_bundle: release_bundle.iter().all(|found| *found),
    })
}
