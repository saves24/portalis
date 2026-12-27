//! Lifecycle sandbox construction and command execution.

use anyhow::{bail, Context, Result};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Instant;

use super::ownership::{host_perl_directories, interpreter_path};
use super::reconcile::{add_host_tool_link, ensure_real_dir};
use super::runtime_available;
use super::types::*;

pub(super) struct Sandbox {
    pub(super) _work: tempfile::TempDir,
    pub(super) stage_root: PathBuf,
    pub(super) package_name: String,
    pub(super) shims: PathBuf,
    pub(super) runlog: PathBuf,
    pub(super) scripts: PathBuf,
    pub(super) script_counter: usize,
    pub(super) service_actions: Vec<String>,
    pub(super) trigger_ms: u128,
    pub(super) temporary_links: Vec<PathBuf>,
    pub(super) temporary_dirs: Vec<PathBuf>,
    pub(super) temporary_files: Vec<PathBuf>,
    pub(super) unshare: Option<PathBuf>,
    pub(super) cas_root: PathBuf,
    pub(super) debconf_package: Option<String>,
    pub(super) debconf_templates: Option<String>,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        self.cleanup_temporary_links();
    }
}

fn write_dpkg_statoverride_shim(shims: &Path) -> Result<()> {
    let body = r#"#!/bin/sh
set -eu

log=/run/portalis-log/statoverride.log

list_mode=0
update_mode=0
add_mode=0
user=""
group=""
filemode=""
pattern=""

while [ $# -gt 0 ]; do
  case "$1" in
    --list|-l)
      list_mode=1; shift ;;
    --update|-u)
      update_mode=1; shift ;;
    --add|-a)
      add_mode=1; shift ;;
    --remove|-r)
      echo "dpkg-statoverride: unsupported option $1" >&2; exit 1 ;;
    --force-all|--root=*)
      shift ;;
    --*)
      echo "dpkg-statoverride: unsupported option $1" >&2; exit 1 ;;
    *)
      if [ "$list_mode" -eq 1 ]; then
        if [ -z "$pattern" ]; then pattern=$1; shift
        else echo "dpkg-statoverride: extra argument $1" >&2; exit 1; fi
      elif [ -z "$user" ]; then user=$1; shift
      elif [ -z "$group" ]; then group=$1; shift
      elif [ -z "$filemode" ]; then filemode=$1; shift
      elif [ -z "$pattern" ]; then pattern=$1; shift
      else echo "dpkg-statoverride: extra argument $1" >&2; exit 1; fi ;;
  esac
done

if [ "$list_mode" -eq 1 ]; then
  if [ ! -f "$log" ]; then exit 1; fi
  while IFS="$(printf '\t')" read -r _u _g _m path; do
    if [ "$path" = "$pattern" ]; then
      printf '%s %s %s %s\n' "$pattern" "$_u" "$_g" "$_m"
      exit 0
    fi
  done < "$log"
  exit 1
fi

if [ "$update_mode" -eq 1 ] && [ "$add_mode" -eq 1 ]; then
  [ $# -eq 0 ] || { echo "dpkg-statoverride: extra arguments" >&2; exit 1; }
  [ -n "$user" ] && [ -n "$group" ] && [ -n "$filemode" ] && [ -n "$pattern" ] || { echo "dpkg-statoverride: missing operands" >&2; exit 1; }
  case "$filemode" in *[!0-7]*|'') echo "dpkg-statoverride: invalid mode $filemode" >&2; exit 1 ;; esac
  case "$pattern" in /*) ;; *) echo "dpkg-statoverride: path must be absolute" >&2; exit 1 ;; esac
  [ -e "$pattern" ] || { echo "dpkg-statoverride: cannot access '$pattern'" >&2; exit 1; }
  chmod "$filemode" "$pattern"
  chown "$user:$group" "$pattern"
  printf '%s\t%s\t%s\t%s\n' "$user" "$group" "$filemode" "$pattern" >> "$log"
  exit 0
fi

if [ "$add_mode" -eq 1 ]; then
  [ $# -eq 0 ] || { echo "dpkg-statoverride: extra arguments" >&2; exit 1; }
  [ -n "$user" ] && [ -n "$group" ] && [ -n "$filemode" ] && [ -n "$pattern" ] || { echo "dpkg-statoverride: missing operands" >&2; exit 1; }
  case "$filemode" in *[!0-7]*|'') echo "dpkg-statoverride: invalid mode $filemode" >&2; exit 1 ;; esac
  case "$pattern" in /*) ;; *) echo "dpkg-statoverride: path must be absolute" >&2; exit 1 ;; esac
  [ -e "$pattern" ] || { echo "dpkg-statoverride: cannot access '$pattern'" >&2; exit 1; }
  chmod "$filemode" "$pattern"
  chown "$user:$group" "$pattern"
  printf '%s\t%s\t%s\t%s\n' "$user" "$group" "$filemode" "$pattern" >> "$log"
  exit 0
fi

echo "dpkg-statoverride: no action requested" >&2
exit 1
"#;
    let path = shims.join("dpkg-statoverride");
    fs::write(&path, body)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn write_adduser_shim(shims: &Path) -> Result<()> {
    let body = r#"#!/bin/sh
set -eu

name=""
group_mode=0
home="/nonexistent"
shell="/usr/sbin/nologin"
gecos=""
uid=""
gid=""
ingroup=""

while [ $# -gt 0 ]; do
  case "$1" in
    --system|--quiet|--disabled-password|--disabled-login|--no-create-home|--force-badname|--allow-bad-names)
      shift ;;
    --group)
      group_mode=1; shift ;;
    --home)
      [ $# -ge 2 ] || { echo "adduser: missing --home value" >&2; exit 1; }
      home=$2; shift 2 ;;
    --home=*)
      home=${1#--home=}; shift ;;
    --shell)
      [ $# -ge 2 ] || { echo "adduser: missing --shell value" >&2; exit 1; }
      shell=$2; shift 2 ;;
    --shell=*)
      shell=${1#--shell=}; shift ;;
    --gecos|--comment)
      [ $# -ge 2 ] || { echo "adduser: missing --gecos value" >&2; exit 1; }
      gecos=$2; shift 2 ;;
    --gecos=*|--comment=*)
      gecos=${1#*=}; shift ;;
    --uid)
      [ $# -ge 2 ] || { echo "adduser: missing --uid value" >&2; exit 1; }
      uid=$2; shift 2 ;;
    --uid=*)
      uid=${1#--uid=}; shift ;;
    --gid)
      [ $# -ge 2 ] || { echo "adduser: missing --gid value" >&2; exit 1; }
      gid=$2; shift 2 ;;
    --gid=*)
      gid=${1#--gid=}; shift ;;
    --ingroup)
      [ $# -ge 2 ] || { echo "adduser: missing --ingroup value" >&2; exit 1; }
      ingroup=$2; shift 2 ;;
    --ingroup=*)
      ingroup=${1#--ingroup=}; shift ;;
    --)
      shift; break ;;
    -*)
      echo "adduser: unsupported option $1" >&2; exit 1 ;;
    *)
      if [ -z "$name" ]; then name=$1; shift; else echo "adduser: extra argument $1" >&2; exit 1; fi ;;
  esac
done
if [ $# -gt 0 ]; then
  if [ -z "$name" ] && [ $# -eq 1 ]; then name=$1; else echo "adduser: extra argument" >&2; exit 1; fi
fi
[ -n "$name" ] || { echo "adduser: missing user name" >&2; exit 1; }
case "$name" in *[!A-Za-z0-9._-]*|-*|.) echo "adduser: invalid user name" >&2; exit 1;; esac
case "$home" in /*) ;; *) echo "adduser: invalid home" >&2; exit 1;; esac
case "$home" in *[!A-Za-z0-9._/+@-]*|*/../*|*..) echo "adduser: invalid home" >&2; exit 1;; esac
case "$shell" in /*) ;; *) echo "adduser: invalid shell" >&2; exit 1;; esac
case "$shell" in *[!A-Za-z0-9._/+@-]*|*/../*|*..) echo "adduser: invalid shell" >&2; exit 1;; esac
user_exists=0
while IFS=: read -r p_name _p_x _p_uid _p_gid _p_gecos _p_home _p_shell; do
  if [ "$p_name" = "$name" ]; then user_exists=1; break; fi
done < /etc/passwd
if [ "$user_exists" -eq 1 ]; then exit 0; fi

group_gid_find() {
  while IFS=: read -r g_name _g_x g_gid _g_rest; do
    if [ "$g_name" = "$1" ]; then printf '%s\n' "$g_gid"; return 0; fi
  done < /etc/group
  return 1
}

id_taken() {
  while IFS=: read -r _n _x id _r; do
    if [ -n "$id" ] && [ "$id" -eq "$1" ] 2>/dev/null; then return 0; fi
  done < /etc/passwd
  while IFS=: read -r _n _x id _r; do
    if [ -n "$id" ] && [ "$id" -eq "$1" ] 2>/dev/null; then return 0; fi
  done < /etc/group
  return 1
}

alloc_id() {
  i=999
  while [ "$i" -ge 100 ]; do
    if ! id_taken "$i"; then printf '%s\n' "$i"; return 0; fi
    i=$((i-1))
  done
  return 1
}

group_name=""
if [ -n "$ingroup" ]; then
  group_name=$ingroup
elif [ "$group_mode" -eq 1 ]; then
  group_name=$name
elif group_gid_find nogroup >/dev/null; then
  group_name="nogroup"
else
  group_name=$name
fi
case "$group_name" in *[!A-Za-z0-9._-]*|-*|.) echo "adduser: invalid group name" >&2; exit 1;; esac

group_exists=0
group_gid=""
if group_gid=$(group_gid_find "$group_name"); then
  group_exists=1
fi
if [ "$group_exists" -eq 0 ]; then
  if [ -n "$ingroup" ]; then echo "adduser: group $ingroup does not exist" >&2; exit 1; fi
  if [ -n "$gid" ]; then
    case "$gid" in *[!0-9]*|'') echo "adduser: invalid gid" >&2; exit 1;; esac
    if id_taken "$gid"; then
      echo "adduser: gid $gid already used" >&2; exit 1
    fi
  else
    gid=$(alloc_id) || { echo "adduser: no free system gid" >&2; exit 1; }
  fi
  group_gid=$gid
fi
if [ -n "$uid" ]; then
  case "$uid" in *[!0-9]*|'') echo "adduser: invalid uid" >&2; exit 1;; esac
  if id_taken "$uid"; then
    echo "adduser: uid $uid already used" >&2; exit 1
  fi
else
  uid=$(alloc_id) || { echo "adduser: no free system uid" >&2; exit 1; }
fi
if [ "$group_exists" -eq 0 ]; then
  printf '%s:x:%s:\n' "$group_name" "$group_gid" >> /etc/group
fi
gecos=$name
printf '%s:x:%s:%s:%s:%s:%s\n' "$name" "$uid" "$group_gid" "$gecos" "$home" "$shell" >> /etc/passwd
printf 'user\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$uid" "$group_gid" "$group_name" "$home" "$shell" >> /run/portalis-log/accounts.log
printf 'group\t%s\t%s\n' "$group_name" "$group_gid" >> /run/portalis-log/accounts.log
exit 0
"#;
    let path = shims.join("adduser");
    fs::write(&path, body)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

impl Sandbox {
    pub(super) fn new(
        paths: &crate::paths::Paths,
        stage_root: &Path,
        package_name: &str,
        command_links: &[(String, String)],
        format: PackageFormat,
    ) -> Result<Self> {
        if !runtime_available() {
            bail!(
                "package scripts require pstratum rootfs isolation or bubblewrap to execute in a controlled container"
            );
        }
        let work = tempfile::tempdir_in(paths.state_dir())
            .context("creating a package script work directory")?;
        let shims = work.path().join("shims");
        let runlog = work.path().join("runlog");
        let scripts = work.path().join("scripts");
        fs::create_dir_all(&shims)?;
        fs::create_dir_all(&runlog)?;
        fs::create_dir_all(&scripts)?;
        let actions = runlog.join("service-actions.log");
        drop(crate::util::create_private(&actions)?);
        let accounts = runlog.join("accounts.log");
        drop(crate::util::create_private(&accounts)?);
        let statoverride = runlog.join("statoverride.log");
        drop(crate::util::create_private(&statoverride)?);
        for name in [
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
        ] {
            let path = shims.join(name);
            let body = format!(
                "#!/bin/sh\nprintf '%s %s\\n' '{name}' \"$*\" >> /run/portalis-log/service-actions.log\nfor arg in \"$@\"; do\n  case \"$arg\" in\n    is-enabled|was-enabled) exit 1 ;;\n    is-active|status) exit 3 ;;\n  esac\ndone\nexit 0\n"
            );
            fs::write(&path, body)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        }
        let ownership_log = runlog.join("ownership.log");
        fs::write(&ownership_log, b"")?;
        for (name, action) in [("chown", "u"), ("chgrp", "g")] {
            let path = shims.join(name);
            let body = format!(
                "#!/bin/sh\nset -e\nrecursive=0\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --) shift; break ;;\n    -R|--recursive) recursive=1; shift ;;\n    -*) shift ;;\n    *) break ;;\n  esac\ndone\nif [ $# -lt 2 ]; then echo \"{name}: missing operand\" >&2; exit 1; fi\nspec=\"$1\"; shift\nfor path in \"$@\"; do\n  if [ ! -e \"$path\" ] && [ ! -L \"$path\" ]; then echo \"{name}: cannot access '$path'\" >&2; exit 1; fi\n  printf '%s\\t%s\\t%s\\t%s\\n' '{action}' \"$recursive\" \"$spec\" \"$path\" >> /run/portalis-log/ownership.log\ndone\n"
            );
            fs::write(&path, body)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        }
        if format == PackageFormat::Debian {
            write_adduser_shim(&shims)?;
            write_dpkg_statoverride_shim(&shims)?;
        }
        for dir in ["etc", "var", "usr"] {
            ensure_real_dir(&stage_root.join(dir))?;
        }
        let mut temporary_links = Vec::new();
        let mut temporary_dirs = Vec::new();
        let mut temporary_files = Vec::new();
        for name in ["passwd", "group", "nsswitch.conf"] {
            let staged = stage_root.join("etc").join(name);
            let host = Path::new("/etc").join(name);
            if fs::symlink_metadata(&staged).is_err() && host.is_file() {
                fs::copy(&host, &staged)
                    .with_context(|| format!("copying /etc/{name} into the stage root"))?;
                fs::set_permissions(&staged, fs::Permissions::from_mode(0o644))?;
                temporary_files.push(staged);
            }
        }
        let usr_bin = stage_root.join("usr/bin");
        if let Ok(metadata) = fs::symlink_metadata(&usr_bin) {
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                let perl = usr_bin.join("perl");
                if fs::symlink_metadata(&perl).is_err() && Path::new("/usr/bin/perl").is_file() {
                    std::os::unix::fs::symlink("/host-tools/bin/perl", &perl)?;
                    temporary_links.push(perl);
                }
            }
        }
        if Path::new("/usr/bin/perl").is_file() {
            for (_host, guest) in host_perl_directories() {
                let relative = guest
                    .strip_prefix("/host-tools/")
                    .map(|rest| format!("usr/{rest}"))
                    .unwrap_or_else(|| guest.clone());
                add_host_tool_link(
                    stage_root,
                    &relative,
                    &guest,
                    &mut temporary_links,
                    &mut temporary_dirs,
                )?;
            }
        }
        for (relative, target) in command_links {
            let path = Path::new(relative);
            if path.is_absolute()
                || path
                    .components()
                    .any(|component| !matches!(component, std::path::Component::Normal(_)))
                || !Path::new(target).is_absolute()
            {
                continue;
            }
            add_host_tool_link(
                stage_root,
                relative,
                target,
                &mut temporary_links,
                &mut temporary_dirs,
            )?;
        }
        let unshare = crate::util::trusted_program("unshare").filter(|path| {
            std::process::Command::new(path)
                .args([
                    "--user",
                    "--map-users=0:0:4294967295",
                    "--map-groups=0:0:4294967295",
                    "--",
                    "/bin/true",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|status| status.success())
                .unwrap_or(false)
        });
        Ok(Self {
            _work: work,
            stage_root: stage_root.to_path_buf(),
            package_name: package_name.to_string(),
            shims,
            runlog,
            scripts,
            script_counter: 0,
            service_actions: Vec::new(),
            trigger_ms: 0,
            temporary_links,
            temporary_dirs,
            temporary_files,
            unshare,
            cas_root: crate::store::layout::cas(paths),
            debconf_package: None,
            debconf_templates: None,
        })
    }

    pub(super) fn set_debconf(&mut self, package: &str, templates: Option<&str>) {
        self.debconf_package = Some(package.to_string());
        self.debconf_templates = templates.map(str::to_string);
    }

    pub(super) fn cleanup_temporary_links(&mut self) {
        while let Some(path) = self.temporary_links.pop() {
            if fs::symlink_metadata(&path)
                .map(|metadata| metadata.file_type().is_symlink())
                .unwrap_or(false)
            {
                let _ = fs::remove_file(&path);
            }
        }
        while let Some(path) = self.temporary_dirs.pop() {
            let _ = fs::remove_dir(&path);
        }
        while let Some(path) = self.temporary_files.pop() {
            let _ = fs::remove_file(&path);
        }
    }

    pub(super) fn run_script(
        &mut self,
        script: &LifecycleScript,
        args: &[String],
        forced_interpreter: Option<&str>,
    ) -> Result<()> {
        let body = script.body.clone();
        let interpreter = forced_interpreter
            .map(str::to_string)
            .or_else(|| script.interpreter.clone());
        let shell = interpreter_path(interpreter.as_deref())?;
        let args = args.to_vec();
        self.invoke(&body, interpreter.as_deref(), &shell, &args, &script.name)
    }

    pub(super) fn run_trigger(&mut self, script: &LifecycleScript, args: &[String]) -> Result<()> {
        let started = Instant::now();
        self.run_script(script, args, None)?;
        self.trigger_ms += started.elapsed().as_millis();
        Ok(())
    }

    pub(super) fn recorded_services(&self) -> Vec<String> {
        self.service_actions.clone()
    }

    pub(super) fn run_install_function(
        &mut self,
        install: &LifecycleScript,
        function: &str,
        args: &[String],
    ) -> Result<()> {
        // The install script is mounted as /portalis-script; run a wrapper
        // that sources it and calls the requested Arch install function.
        let wrapper = format!(
            "set -e\n. /portalis-script\nif command -v {function} >/dev/null 2>&1; then {function} \"$@\"; fi\n"
        );
        self.invoke_arch(&wrapper, install, args, function)
    }

    pub(super) fn invoke_arch(
        &mut self,
        wrapper: &str,
        install: &LifecycleScript,
        args: &[String],
        label: &str,
    ) -> Result<()> {
        let interpreter = interpreter_path(install.interpreter.as_deref())?;
        self.invoke_with_sources(wrapper, install, &interpreter, args, label)
    }

    pub(super) fn run_command(&mut self, command: &str, args: &[String]) -> Result<()> {
        let body = format!("#!/bin/sh\nset -e\nexec {command} \"$@\"\n");
        let script = LifecycleScript {
            name: "arch-hook".to_string(),
            interpreter: Some("#!/bin/sh".to_string()),
            body,
        };
        self.run_script(&script, args, Some("/bin/sh"))
    }

    pub(super) fn invoke(
        &mut self,
        body: &str,
        interpreter: Option<&str>,
        shell: &str,
        args: &[String],
        label: &str,
    ) -> Result<()> {
        let script = LifecycleScript {
            name: label.to_string(),
            interpreter: interpreter.map(str::to_string),
            body: body.to_string(),
        };
        self.invoke_with_sources(body, &script, shell, args, label)
    }
}
