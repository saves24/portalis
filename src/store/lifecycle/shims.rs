//! Unified lifecycle shim interceptors: one POSIX sh script dispatched via
//! `${0##*/}` for service commands and chown/chgrp.

use anyhow::{Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

pub(super) const SERVICE_COMMANDS: &[&str] = &[
    "systemctl",
    "service",
    "invoke-rc.d",
    "deb-systemd-helper",
    "deb-systemd-invoke",
    "update-rc.d",
    "chkconfig",
    "rc-update",
    "rc-service",
    "systemd-run",
];

pub(super) const ACCOUNT_COMMANDS: &[&str] = &[
    "adduser", "useradd", "groupadd", "addgroup", "usermod", "groupmod", "userdel", "groupdel",
    "deluser", "delgroup",
];

const INTERCEPT_SCRIPT: &str = r#"#!/bin/sh
name=${0##*/}
case "$name" in
  chown|chgrp)
    if [ "$name" = chgrp ]; then action=g; else action=u; fi
    set -e
    recursive=0
    spec=
    count=0
    while [ $# -gt 0 ]; do
      case "$1" in
        -R|--recursive) recursive=1; shift ;;
        --)
          shift
          while [ $# -gt 0 ]; do
            if [ ! -e "$1" ] && [ ! -L "$1" ]; then echo "$name: cannot access '$1'" >&2; exit 1; fi
            printf 'ownership\t%s\t%s\t%s\t%s\n' "$action" "$recursive" "$spec" "$1" >> /run/portalis-log/intercept.log
            count=$((count + 1))
            shift
          done
          break
          ;;
        -*) shift ;;
        *)
          if [ -z "$spec" ]; then
            spec="$1"
          else
            if [ ! -e "$1" ] && [ ! -L "$1" ]; then echo "$name: cannot access '$1'" >&2; exit 1; fi
            printf 'ownership\t%s\t%s\t%s\t%s\n' "$action" "$recursive" "$spec" "$1" >> /run/portalis-log/intercept.log
            count=$((count + 1))
          fi
          shift
          ;;
      esac
    done
    if [ -z "$spec" ]; then echo "$name: missing operand" >&2; exit 1; fi
    if [ "$count" -eq 0 ]; then echo "$name: missing operand after '$spec'" >&2; exit 1; fi
    ;;
  adduser|useradd|groupadd|addgroup|usermod|groupmod|userdel|groupdel|deluser|delgroup)
    printf 'account\t%s' "$name" >> /run/portalis-log/intercept.log
    for arg in "$@"; do
      printf '\t%s' "$arg" >> /run/portalis-log/intercept.log
    done
    printf '\n' >> /run/portalis-log/intercept.log
    exit 0
    ;;
  dpkg-statoverride|py3compile|py3clean)
    exit 0
    ;;
  setcap)
    cap= target=
    for arg in "$@"; do
      case "$arg" in
        cap_*) cap="$arg" ;;
        /*) target="$arg" ;;
      esac
    done
    if [ -n "$cap" ] && [ -n "$target" ]; then
      printf 'capability\t%s\t%s\n' "$cap" "$target" >> /run/portalis-log/intercept.log
    fi
    exit 0
    ;;
  dpkg-divert)
    if [ "$1" = "--truename" ] && [ -n "$2" ]; then
      case "$2" in
        /bin/*|/sbin/*|/lib/*) printf '/usr%s\n' "$2" ;;
        *) printf '%s\n' "$2" ;;
      esac
    fi
    exit 0
    ;;
  *)
    printf 'service\t%s\t%s\n' "$name" "$*" >> /run/portalis-log/intercept.log
    for arg in "$@"; do
      case "$arg" in
        is-enabled|was-enabled) exit 1 ;;
        is-active|status) exit 3 ;;
      esac
    done
    exit 0
    ;;
esac
"#;

pub(super) fn install(shims: &Path) -> Result<()> {
    fs::create_dir_all(shims)
        .with_context(|| format!("creating shim directory {}", shims.display()))?;
    let script = shims.join("portalis-intercept");
    fs::write(&script, INTERCEPT_SCRIPT)
        .with_context(|| format!("writing {}", script.display()))?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
    let mut names: Vec<&str> = SERVICE_COMMANDS.to_vec();
    names.extend(["chown", "chgrp"]);
    names.extend([
        "dpkg-statoverride",
        "dpkg-divert",
        "py3compile",
        "py3clean",
        "setcap",
    ]);
    names.extend(ACCOUNT_COMMANDS);
    for name in names {
        let link = shims.join(name);
        if fs::symlink_metadata(&link).is_ok() {
            fs::remove_file(&link)
                .with_context(|| format!("replacing existing shim {}", link.display()))?;
        }
        std::os::unix::fs::symlink("portalis-intercept", &link)
            .with_context(|| format!("linking shim {}", link.display()))?;
    }
    Ok(())
}
