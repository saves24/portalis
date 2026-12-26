//! Small helpers that push bwrap argument pairs/sequences onto an argument list.

/// Pushes `--ro-bind source target`.
pub(crate) fn ro_bind(
    args: &mut Vec<String>,
    source: impl Into<String>,
    target: impl Into<String>,
) {
    args.push("--ro-bind".into());
    args.push(source.into());
    args.push(target.into());
}

/// Pushes `--bind source target`.
pub(crate) fn bind(args: &mut Vec<String>, source: impl Into<String>, target: impl Into<String>) {
    args.push("--bind".into());
    args.push(source.into());
    args.push(target.into());
}

/// Pushes `--dir target`.
pub(crate) fn dir(args: &mut Vec<String>, target: impl Into<String>) {
    args.push("--dir".into());
    args.push(target.into());
}

/// Pushes `--tmpfs target`.
pub(crate) fn tmpfs(args: &mut Vec<String>, target: impl Into<String>) {
    args.push("--tmpfs".into());
    args.push(target.into());
}

/// Pushes `--symlink target link`.
pub(crate) fn symlink(args: &mut Vec<String>, target: impl Into<String>, link: impl Into<String>) {
    args.push("--symlink".into());
    args.push(target.into());
    args.push(link.into());
}

/// Pushes `--proc target`.
pub(crate) fn proc(args: &mut Vec<String>, target: impl Into<String>) {
    args.push("--proc".into());
    args.push(target.into());
}

/// Pushes `--dev target`.
pub(crate) fn dev(args: &mut Vec<String>, target: impl Into<String>) {
    args.push("--dev".into());
    args.push(target.into());
}

/// Pushes `--chdir target`.
pub(crate) fn chdir(args: &mut Vec<String>, target: impl Into<String>) {
    args.push("--chdir".into());
    args.push(target.into());
}

/// Pushes `--setenv key value`.
pub(crate) fn setenv(args: &mut Vec<String>, key: impl Into<String>, value: impl Into<String>) {
    args.push("--setenv".into());
    args.push(key.into());
    args.push(value.into());
}
