# Portalis

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru-RU.md)

## What it is

Portalis is a lightweight package manager for Linux, designed for embedded systems and servers. It installs software from local archives, creates host launchers for installed commands, and supports upgrade, rollback and removal. The installed command is `moirse`.

Dependencies of a prebuilt archive are placed with the software in its own directory and are not installed into the host package manager. Source archives are built in their own directory. Installation reports the services associated with the software; enabling, disabling or removing them remains the user's choice.

## User containers

The normal-user scope is used to install and run standalone software without root privileges. User container data is stored centrally under `~/.portalis/`, and command entries are installed in `~/.local/bin/`. Installation in the user scope does not modify system directories or affect the system-wide software environment.

User containers are intended only for installing and running standalone software and do not support:

- files with setuid/setgid permission bits;
- file capabilities (File Capabilities);
- software requiring system-level integration through mechanisms such as systemd, sysusers, or tmpfiles;
- packages containing package lifecycle hooks.

System-wide software installation still requires root privileges.

## Requirements

- Linux on x86_64 or aarch64.
- Root privileges are required only for system-wide installation; normal users may use user containers without root privileges.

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
| `moirse profile install ARCHIVE...` | Install one or more source or prebuilt archives. |
| `moirse profile upgrade ARCHIVE...` | Upgrade installed software from one or more archives. |
| `moirse profile remove NAME` | Remove all stores for a software name; `moirse profile remove --all` removes every store, and `moirse profile remove all` removes only the software named all. |
| `moirse profile ls` | List installed software and command launchers. |
| `moirse profile which SOFTWARE` | Show the installed store selected for a software name. |
| `moirse profile rollback NAME VERSION` | Switch a software name back to an archived version. |
| `moirse profile clean` | Show collectible stores; `moirse profile clean --yes` removes them. |
| `moirse profile generations` | List the generations recorded for the system profile. |
| `moirse profile use [GENERATION]` | Switch to a previous generation by default, or to a specific generation number. |
| `moirse profile wipe [KEEP]` | Remove old generations, keeping the current one plus the newest KEEP old generations (default 1; 0 keeps only the current one). |
| `moirse profile repair` | Rebuild the current generation's sw tree and host links, then validate. |
| `moirse profile doctor` | Check the Portalis layout, stores, runtime and host integration health. |
| `moirse profile config` | Show the current store unit configuration and status. |
| `moirse --version` | Print the installed Portalis version. |
| `moirse --help` | Show command help; `moirse <command> --help` shows options for one command. |

## Notes

- Root manages system-wide installations; normal users manage their own user containers without sudo.
- The official installer checks the release checksum before installing.
- Dependencies are not installed on the host.
- Services associated with software stay disabled by default.

## Stores, generations and host links

- Stores are immutable: an upgrade or re-install creates a new store directory instead of modifying the old one, and old store directories are kept until pruned.
- The profile's current generation determines which store is active; old stores become collectible only after a generation wipe/prune followed by `moirse profile clean`.
- Host links: commands, systemd units, sysusers, tmpfiles and similar integration files are linked from the store to host paths. When host links change, systemd units are linked and a `daemon-reload` is attempted, but units are not automatically enabled or started; the user enables and starts them explicitly.
- `/etc` configuration files remain inside the store; they are not automatically mapped or overwritten on the host, and there is no full config-protect implementation.

## License

Portalis is released under the MIT License.
