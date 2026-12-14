use anyhow::{Context, Result};
use std::collections::BTreeSet;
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

/// The recipe a bare ELF executable needs. Its path inside the stage is the
/// file name, the same layout a prebuilt archive keeps for a payload file.
pub(crate) fn raw_elf_recipe_text(
    name: &str,
    version: &str,
    file_name: &str,
    sha256: &str,
) -> Result<String> {
    one_line("the package name", name)?;
    one_line("the package version", version)?;
    one_line("the file name", file_name)?;
    Ok(format!(
        "package.name = {name}\n\
         package.version = {version}\n\
         source.kind = binary\n\
         source.file = {file_name}\n\
         source.sha256 = {sha256}\n\
         build.system = custom\n\
         install.prefix = /\n"
    ))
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
            "{file_name} is not something this can import; use a tar archive, ZIP, or a .deb \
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
    let parsed = control
        .as_ref()
        .map(|control| (control.name.clone(), control.version.clone()))
        .or_else(|| {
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
                    "cannot read a package name from {file_name}; rename it to <name>.tar.zst, <name>.zip, or <name>-<version>.tar.gz"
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
    let (deb_depends, deb_maintainer_scripts) = control
        .map(|control| (control.depends, control.maintainer_scripts))
        .unwrap_or_default();
    cleanup.disarm();
    Ok(Derived {
        recipe,
        payload,
        temporary,
        work,
        source_like: scan.source_like,
        prebuilt_like: scan.prebuilt_like,
        deb_depends,
        deb_maintainer_scripts,
    })
}

struct ArchiveScan {
    setuid: Vec<String>,
    setgid: Vec<String>,
    source_like: Option<String>,
    prebuilt_like: bool,
    release_bundle: bool,
}

/// Top-level names a package payload may use when it is rooted at `/`.
const ROOT_ENTRIES: [&str; 21] = [
    "bin", "boot", "dev", "etc", "home", "lib", "lib32", "lib64", "libexec", "media", "mnt", "opt",
    "proc", "root", "run", "sbin", "srv", "sys", "tmp", "usr", "var",
];

fn path_parts(path: &str) -> Vec<&str> {
    path.trim_start_matches("./")
        .trim_start_matches('/')
        .split('/')
        .filter(|part| !part.is_empty())
        .collect()
}

fn is_root_entry(name: &str) -> bool {
    ROOT_ENTRIES.contains(&name)
}

fn is_top_level_document(name: &str) -> bool {
    const DOCS: [&str; 8] = [
        "README",
        "LICENSE",
        "COPYING",
        "CHANGELOG",
        "AUTHORS",
        "INSTALL",
        "NEWS",
        "NOTICE",
    ];
    let upper = name.to_ascii_uppercase();
    DOCS.iter().any(|doc| {
        upper == *doc
            || upper.starts_with(&format!("{doc}."))
            || upper.starts_with(&format!("{doc}-"))
    })
}

/// True when the payload is laid out like a package rooted at `/`, rather than
/// an arbitrary source tree. One wrapper directory is allowed, as in a GitHub
/// source archive; top-level release documents and files do not change the
/// answer.
fn looks_like_prebuilt(members: &[crate::archive::MemberMode]) -> bool {
    let mut roots = BTreeSet::new();
    for member in members {
        let parts = path_parts(&member.path);
        let Some(first) = parts.first() else {
            continue;
        };
        if parts.len() > 1 || is_directory(member) {
            roots.insert((*first).to_string());
        }
    }
    let roots: Vec<String> = roots
        .into_iter()
        .filter(|name| !is_top_level_document(name))
        .collect();
    if roots.is_empty() {
        return false;
    }
    if roots.len() > 1 {
        return roots.iter().all(|name| is_root_entry(name));
    }

    let wrapper = &roots[0];
    if is_root_entry(wrapper) {
        return true;
    }
    let mut saw_content = false;
    for member in members {
        let parts = path_parts(&member.path);
        if parts.first().copied() != Some(wrapper.as_str()) {
            continue;
        }
        let Some(second) = parts.get(1) else {
            continue;
        };
        if parts.len() == 2 && !is_directory(member) {
            continue;
        }
        if is_top_level_document(second) {
            continue;
        }
        saw_content = true;
        if !is_root_entry(second) {
            return false;
        }
    }
    saw_content
}

fn is_directory(member: &crate::archive::MemberMode) -> bool {
    member.path.ends_with('/') || member.mode & 0o170000 == 0o040000
}

fn privileged_modes(payload: &Path, creds: Option<(u32, u32)>) -> Result<ArchiveScan> {
    let mut file =
        std::fs::File::open(payload).with_context(|| format!("opening {}", payload.display()))?;
    let mut setuid = Vec::new();
    let mut setgid = Vec::new();
    let mut source_like: Option<String> = None;
    let mut release_bundle = [false; 4];
    let members = crate::archive::member_modes(&mut file, creds)?;
    let prebuilt_like = looks_like_prebuilt(&members);
    for member in members {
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
        prebuilt_like,
        release_bundle: release_bundle.iter().all(|found| *found),
    })
}

#[cfg(test)]
mod tests {
    use super::looks_like_prebuilt;
    use crate::archive::MemberMode;

    fn member(path: &str, mode: u32) -> MemberMode {
        MemberMode {
            path: path.to_string(),
            mode,
            gid: None,
            gname: None,
        }
    }

    #[test]
    fn top_level_release_files_do_not_hide_a_prebuilt_layout() {
        let members = [
            member("usr/bin/tool", 0o100755),
            member("install.sh", 0o100755),
            member("tool.sha256", 0o100644),
        ];
        assert!(looks_like_prebuilt(&members));
    }

    #[test]
    fn a_wrapper_ignores_its_top_level_release_files() {
        let members = [
            member("tool-1.0/usr/bin/tool", 0o100755),
            member("tool-1.0/install.sh", 0o100755),
            member("tool-1.0/tool.sha256", 0o100644),
        ];
        assert!(looks_like_prebuilt(&members));
    }

    #[test]
    fn a_source_tree_is_not_mistaken_for_a_prebuilt_layout() {
        let members = [
            member("tool-1.0/src/main.c", 0o100644),
            member("tool-1.0/README.md", 0o100644),
        ];
        assert!(!looks_like_prebuilt(&members));
    }
}
