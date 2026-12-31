//! Executable inspection and library directory collection.

use super::exec::{runpath_component_is_safe, ExecutableFormat, MAX_ELF_INSPECT_SIZE};
use super::file_capability;
use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub(crate) fn inspect_executable_format(
    path: &Path,
    file: &mut fs::File,
    allowed_root: Option<&Path>,
) -> Result<ExecutableFormat> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))
        .with_context(|| format!("seeking {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("reading metadata for {}", path.display()))?;
    let mut prefix = [0u8; 4];
    let mut total = 0usize;
    while total < prefix.len() {
        match file.read(&mut prefix[total..]) {
            Ok(0) => break,
            Ok(read) => total += read,
            Err(error) => bail!("reading executable {}: {error}", path.display()),
        }
    }
    if total == 4 && &prefix == b"\x7fELF" {
        if metadata.len() > MAX_ELF_INSPECT_SIZE {
            bail!(
                "ELF file {} is larger than {} bytes and cannot be inspected safely",
                path.display(),
                MAX_ELF_INSPECT_SIZE
            );
        }
        file.seek(SeekFrom::Start(0))
            .with_context(|| format!("seeking {}", path.display()))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .with_context(|| format!("reading ELF file {}", path.display()))?;
        let elf = goblin::elf::Elf::parse(&bytes)
            .map_err(|error| anyhow::anyhow!("invalid ELF file {}: {error}", path.display()))?;
        if let Some(dynamic) = &elf.dynamic {
            for entry in &dynamic.dyns {
                if matches!(
                    entry.d_tag,
                    goblin::elf::dynamic::DT_RPATH | goblin::elf::dynamic::DT_RUNPATH
                ) {
                    let Some(value) = elf.dynstrtab.get_at(entry.d_val as usize) else {
                        continue;
                    };
                    for component in value.split(':') {
                        if !runpath_component_is_safe(path, component, allowed_root) {
                            bail!(
                                "ELF file {} has an unsafe library search path {:?}",
                                path.display(),
                                component
                            );
                        }
                    }
                }
            }
        }
        let expected_machine = match std::env::consts::ARCH {
            "x86_64" => Some(goblin::elf::header::EM_X86_64),
            "aarch64" => Some(goblin::elf::header::EM_AARCH64),
            _ => None,
        };
        if let Some(expected_machine) = expected_machine {
            if elf.header.e_machine != expected_machine {
                bail!(
                    "ELF file {} architecture {} does not match host architecture {}",
                    path.display(),
                    elf.header.e_machine,
                    std::env::consts::ARCH
                );
            }
        }
        if let Some(interpreter) = elf.interpreter {
            let interpreter = interpreter.to_string();
            if interpreter.is_empty() {
                bail!("dynamic ELF file {} has an empty PT_INTERP", path.display());
            }
            return Ok(ExecutableFormat::DynamicElf { interpreter });
        }
        return Ok(ExecutableFormat::StaticElf);
    }
    if total >= 2 && &prefix[..2] == b"#!" {
        file.seek(SeekFrom::Start(0))
            .with_context(|| format!("seeking {}", path.display()))?;
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match file.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {
                    if byte[0] == b'\n' {
                        break;
                    }
                    line.push(byte[0]);
                    if line.len() >= 512 {
                        bail!(
                            "script shebang in {} is too long to inspect",
                            path.display()
                        );
                    }
                }
                Err(error) => bail!("reading shebang from {}: {error}", path.display()),
            }
        }
        return parse_shebang(path, &line);
    }
    Ok(ExecutableFormat::NotElf)
}

pub(crate) fn parse_shebang(path: &Path, line: &[u8]) -> Result<ExecutableFormat> {
    if !line.starts_with(b"#!") {
        bail!("invalid shebang in {}", path.display());
    }
    let rest = &line[2..];
    let mut index = 0usize;
    while index < rest.len() && matches!(rest[index], b' ' | b'\t') {
        index += 1;
    }
    let start = index;
    while index < rest.len() && !matches!(rest[index], b' ' | b'\t') {
        index += 1;
    }
    let interpreter_bytes = &rest[start..index];
    if interpreter_bytes.is_empty() {
        bail!(
            "script {} has a shebang without an interpreter",
            path.display()
        );
    }
    let interpreter = std::str::from_utf8(interpreter_bytes)
        .map_err(|_| {
            anyhow::anyhow!(
                "script {} has a non-UTF-8 shebang interpreter",
                path.display()
            )
        })?
        .to_string();
    if !interpreter.starts_with('/') {
        bail!(
            "script {} shebang interpreter is not absolute: {interpreter}",
            path.display()
        );
    }
    while index < rest.len() && matches!(rest[index], b' ' | b'\t') {
        index += 1;
    }
    let arg_bytes = &rest[index..];
    let argument = if arg_bytes.is_empty() {
        None
    } else {
        Some(
            std::str::from_utf8(arg_bytes)
                .map_err(|_| {
                    anyhow::anyhow!("script {} has a non-UTF-8 shebang argument", path.display())
                })?
                .trim()
                .to_string(),
        )
        .filter(|value| !value.is_empty())
    };
    Ok(ExecutableFormat::Script {
        interpreter,
        argument,
    })
}

pub(crate) fn open_checked_executable(path: &Path, role: &str) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("reading executable metadata {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!("{role} is not a regular file: {}", path.display());
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o6000 != 0 {
        bail!(
            "refusing {role} with privileged mode {:o}: {}",
            mode,
            path.display()
        );
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening {role} {}", path.display()))?;
    let opened = file
        .metadata()
        .with_context(|| format!("reading metadata for {role} {}", path.display()))?;
    if !opened.file_type().is_file() {
        bail!("{role} is not a regular file: {}", path.display());
    }
    if opened.permissions().mode() & 0o6000 != 0 {
        bail!(
            "refusing {role} with privileged mode {:o}: {}",
            opened.permissions().mode() & 0o7777,
            path.display()
        );
    }
    file_capability::ensure_open_file_absent(&file, path, role)?;
    Ok(file)
}

pub(crate) fn open_checked_view_executable(path: &Path, role: &str) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening {role} {} in the runtime view", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("reading metadata for {role} {}", path.display()))?;
    if !metadata.file_type().is_file() {
        bail!(
            "{role} is not a regular file in the runtime view: {}",
            path.display()
        );
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & 0o6000 != 0 {
        bail!(
            "refusing {role} with privileged mode {:o} in the runtime view: {}",
            mode,
            path.display()
        );
    }
    file_capability::ensure_open_file_absent(&file, path, role)?;
    Ok(file)
}


pub(crate) fn store_library_dirs(roots: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for root in roots {
        let mut local = Vec::new();
        for candidate in ["lib", "lib64", "usr/lib", "usr/lib64"] {
            collect_library_dirs(root, &root.join(candidate), 2, &mut local)?;
        }
        local.sort();
        local.dedup();
        for directory in local {
            if !dirs.contains(&directory) {
                dirs.push(directory);
            }
        }
    }
    Ok(dirs)
}

pub(crate) fn library_link_stays_inside(root: &Path, path: &Path) -> Result<bool> {
    let target = fs::read_link(path)?;
    let candidate = if target.is_absolute() {
        target
    } else {
        match path.parent() {
            Some(parent) => parent.join(target),
            None => return Ok(false),
        }
    };
    let mut normalized = std::path::PathBuf::new();
    for component in candidate.components() {
        match component {
            std::path::Component::RootDir => normalized.push("/"),
            std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => normalized.push(part),
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    return Ok(false);
                }
            }
            std::path::Component::Prefix(_) => return Ok(false),
        }
    }
    Ok(normalized.starts_with(root))
}

pub(crate) fn collect_library_dirs(
    root: &Path,
    directory: &Path,
    depth: usize,
    dirs: &mut Vec<PathBuf>,
) -> Result<()> {
    let metadata = match fs::symlink_metadata(directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() {
        if !library_link_stays_inside(root, directory)? {
            bail!(
                "store library directory symlink {} escapes its layer",
                directory.display()
            );
        }
        return Ok(());
    }
    if !metadata.is_dir() {
        return Ok(());
    }
    let entries = fs::read_dir(directory)?;
    let mut children = Vec::new();
    let mut has_library = false;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() && !library_link_stays_inside(root, &path)? {
            bail!("store library symlink {} escapes its layer", path.display());
        }
        if metadata.is_dir() {
            if depth > 0 {
                children.push(path);
            }
            continue;
        }
        if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
            if name.contains(".so") {
                has_library = true;
            }
        }
    }
    if has_library {
        dirs.push(directory.to_path_buf());
    }
    for child in children {
        collect_library_dirs(root, &child, depth - 1, dirs)?;
    }
    Ok(())
}
