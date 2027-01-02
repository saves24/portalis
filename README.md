# Portalis

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru-RU.md)

## What it is

Portalis is a lightweight, Nix-inspired package manager for Linux with immutable content-addressed stores, atomic profile generations, rollback, and package lifecycle management. It installs software from local archives, creates host launchers for installed commands, and supports upgrade, rollback and removal. The installed command is `moirse`.

Dependencies of a prebuilt archive are placed with the software in its own directory and are not installed into the host package manager. Source archives are built in their own directory. Installation reports the services associated with the software; enabling, disabling or removing them remains the user's choice.

## User stores

The user scope installs self-contained software without root privileges, using `--user`. User-scope data is stored under `~/.portalis/`, and command entry points are ordinary Store symlinks in `~/.local/bin/`. Commands run directly with the current user's privileges, without a sandbox or a private home, and without network or filesystem permission isolation. Operations in this scope do not modify system directories or the system-wide software environment.

User-scope installation supports self-contained software only and rejects:

- files carrying setuid or setgid permission bits;
- file capabilities;
- system-level integration, including systemd, sysusers, tmpfiles, udev, dbus, firmware, kernel modules, early-boot requirements, and system integration paths;
- packages containing lifecycle scripts, triggers, or intercepted service actions.

System-wide installation still requires root privileges and uses `--system`. System Store files preserve the owner, setuid/setgid bits, and file capabilities recorded in the package, so privileged system programs work normally; the user scope still rejects them. In the system scope, locally provided prebuilt DEB, RPM, and Arch packages can be installed into the same Store, running on the current host runtime with ELF shared-library dependencies checked; incompatible packages are rejected before anything is written to the Store. The user-scope restrictions are unchanged. Cross-format lifecycle scripts run in the system scope with the host's existing tools; unsupported triggers and hooks are rejected before execution.

Cross-format installation supports local prebuilt packages, but it does not guarantee that every package will run: lifecycle scripts, host libraries, and ABI expectations may differ between distributions. For important or system-level software, prefer building from source with Portalis or using a package in the host's native format.

## Requirements

- Linux on x86_64 or aarch64.
- System-wide installation requires root privileges. User-scope operations do not require root privileges.

## Install

Download the latest release from:

<https://github.com/saves24/portalis/releases/latest>

Run the official installer as root:

```sh
curl -fsSL https://raw.githubusercontent.com/saves24/portalis/master/install.sh | sudo sh
```

To install the latest release explicitly:

```sh
curl -fsSL https://raw.githubusercontent.com/saves24/portalis/master/install.sh | sudo sh -s -- latest
```

To install a specific version, pass its version number:

```sh
curl -fsSL https://raw.githubusercontent.com/saves24/portalis/master/install.sh | sudo sh -s -- <version>
```

Check the installed version:

```sh
moirse --version
```

## Command reference

All user-facing commands are provided by `moirse`:

| Command | Purpose |
| --- | --- |
| `moirse profile install --user ARCHIVE...` | Install one or more source or prebuilt archives into the user store. |
| `sudo moirse profile install --system ARCHIVE...` | Install one or more source or prebuilt archives into the system store. |
| `moirse profile upgrade --user ARCHIVE...` | Upgrade installed software in the user store from one or more archives. |
| `sudo moirse profile upgrade --system ARCHIVE...` | Upgrade installed software in the system store from one or more archives. |
| `moirse profile remove --user NAME` | Remove all stores for a software name in the user store; `moirse profile remove --user --all` removes every store. |
| `sudo moirse profile remove --system NAME` | Remove all stores for a software name in the system store; `sudo moirse profile remove --system --all` removes every store. |
| `moirse profile ls --user` | List installed software and command entry points in the user store. |
| `sudo moirse profile ls --system` | List installed software and command entry points in the system store. |
| `moirse profile which --user SOFTWARE` | Show the installed store selected for a software name in the user store. |
| `sudo moirse profile which --system SOFTWARE` | Show the installed store selected for a software name in the system store. |
| `moirse profile rollback --user NAME VERSION` | Switch a software name in the user store back to an archived version. |
| `sudo moirse profile rollback --system NAME VERSION` | Switch a software name in the system store back to an archived version. |
| `moirse profile clean --user` | Show collectible stores in the user store; `moirse profile clean --user --yes` removes them. |
| `sudo moirse profile clean --system` | Show collectible stores in the system store; `sudo moirse profile clean --system --yes` removes them. |
| `moirse profile generations --user` | List the generations recorded for the current user profile. |
| `sudo moirse profile generations --system` | List the generations recorded for the current system profile. |
| `moirse profile use --user [GENERATION]` | Switch the user profile to a previous generation by default, or to a specific generation number. |
| `sudo moirse profile use --system [GENERATION]` | Switch the system profile to a previous generation by default, or to a specific generation number. |
| `moirse profile wipe --user [KEEP]` | Remove old user-profile generations, keeping the current one plus the newest KEEP old generations (default 1; 0 keeps only the current one). |
| `sudo moirse profile wipe --system [KEEP]` | Remove old system-profile generations, keeping the current one plus the newest KEEP old generations (default 1; 0 keeps only the current one). |
| `moirse profile repair --user` | Rebuild and validate the current generation of the user profile. |
| `sudo moirse profile repair --system` | Rebuild and validate the current generation of the system profile. |
| `moirse profile doctor --user` | Check the Portalis layout, stores and build sandbox health for the user scope. |
| `sudo moirse profile doctor --system` | Check the Portalis layout, stores and host integration health for the system scope. |
| `moirse profile config --user` | Show the current store unit configuration and status for the user scope. |
| `sudo moirse profile config --system` | Show the current store unit configuration and status for the system scope. |
| `moirse --version` | Print the installed Portalis version. |
| `moirse --help` | Show command help; `moirse <command> --help` shows options for one command. |

## Notes

- Root manages system-wide installations; user-scope software is managed by the corresponding user without `sudo`.
- The official installer checks the release checksum before installing.
- Dependencies are not installed on the host.
- Services associated with software stay disabled by default.

## Stores, generations and host links

- Stores are immutable: an upgrade or re-install creates a new store directory instead of modifying the old one, and old store directories are kept until pruned.
- The profile's current generation determines which store is active; old stores become collectible only after a generation wipe/prune followed by `moirse profile clean --user` (or `sudo moirse profile clean --system`).
- Host links: commands, systemd units, sysusers, tmpfiles and similar integration files are linked from the store to host paths. When host links change, systemd units are linked and a `daemon-reload` is attempted, but units are not automatically enabled or started; the user enables and starts them explicitly.
- Missing `/etc` configuration files are copied from the store to the host; existing host files are preserved, and unmodified defaults are updated during generation changes using three-way comparison.

## License

Portalis is released under the MIT License.
