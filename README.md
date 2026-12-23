# Portalis

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru-RU.md)

## What it is

Portalis is a package manager for Linux. It installs software from local archives, creates host launchers for installed commands, and supports upgrade, rollback and removal. The installed command is `moirse`.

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
| `moirse install ARCHIVE...` | Install one or more source or prebuilt archives. |
| `moirse upgrade ARCHIVE...` | Upgrade installed software from one or more archives. |
| `moirse remove NAME` | Remove all stores for a software name; use `moirse remove all` to remove every store. |
| `moirse ls` | List installed application stores and command launchers. |
| `moirse which SOFTWARE` | Show the installed store selected for a software name. |
| `moirse rollback SOFTWARE VERSION` | Switch a software name back to an archived version. |
| `moirse clean` | Show inactive stores; `moirse clean --yes` removes them. |
| `moirse doctor` | Check the Portalis layout, stores, runtime and host integration health. |
| `moirse config` | Show the current store unit configuration and status. |
| `moirse --version` | Print the installed Portalis version. |
| `moirse --help` | Show command help; `moirse <command> --help` shows options for one command. |

## Notes

- Root manages system-wide installations; normal users manage their own user containers without sudo.
- The official installer checks the release checksum before installing.
- Dependencies are not installed on the host.
- Services associated with software stay disabled by default.

## License

Portalis is released under the MIT License.
