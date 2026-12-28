# Portalis

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru-RU.md)

## What it is

Portalis is a lightweight, Nix-inspired package manager for Linux with immutable content-addressed stores, atomic profile generations, rollback, and sandboxed package lifecycle management. It installs software from local archives, creates host launchers for installed commands, and supports upgrade, rollback and removal. The installed command is `moirse`.

Dependencies of a prebuilt archive are placed with the software in its own directory and are not installed into the host package manager. Source archives are built in their own directory. Installation reports the services associated with the software; enabling, disabling or removing them remains the user's choice.

## User containers

The user scope installs and runs self-contained software without root privileges. User-scope data is stored under `~/.portalis/`, and command launchers are installed in `~/.local/bin/`. Operations in this scope do not modify system directories or the system-wide software environment.

User containers are sandboxed Store Views derived from the same stores, profile generations, and `current` generation view as system-scope software; they are not independent container images. The standard system installation provides the root-owned, non-setuid `/portalis/runtime/pstratum-sandbox`. User-scope commands use `~/.portalis/runtime/pstratum`, which normally links to that runtime; on systems where AppArmor restricts unprivileged user namespaces, the corresponding `portalis-user-pstratum` AppArmor profile is required as well.

The private home for each software item is `~/.portalis/containers/<software>/home`. Execution permissions are read from the `runtime` section of the store manifest, which declares `network`, `home`, `host_paths`, and `runtime_dir`. A package archive may include a `.portalis-runtime.json` file at its root to declare these `manifest.runtime` permissions; installation validates the file and records the resulting policy in the store manifest. An invalid permissions file causes installation to fail. System-level integration is supported only in the system scope.

User-scope installation supports self-contained software only and rejects:

- files carrying setuid or setgid permission bits;
- file capabilities;
- system-level integration, including systemd, sysusers, tmpfiles, udev, dbus, firmware, kernel modules, early-boot requirements, and system integration paths;
- packages containing lifecycle scripts, triggers, or intercepted service actions.

System-wide installation still requires root privileges.

## Requirements

- Linux on x86_64 or aarch64.
- System-wide installation requires root privileges. Once the system runtime is installed, user-scope operations do not require root privileges.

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
| `moirse profile remove NAME` | Remove all stores for a software name; `moirse profile remove --all` removes every store. |
| `moirse profile ls` | List installed software and command launchers. |
| `moirse profile which SOFTWARE` | Show the installed store selected for a software name. |
| `moirse profile rollback NAME VERSION` | Switch a software name back to an archived version. |
| `moirse profile clean` | Show collectible stores; `moirse profile clean --yes` removes them. |
| `moirse profile generations` | List the generations recorded for the current profile. |
| `moirse profile use [GENERATION]` | Switch to a previous generation by default, or to a specific generation number. |
| `moirse profile wipe [KEEP]` | Remove old generations, keeping the current one plus the newest KEEP old generations (default 1; 0 keeps only the current one). |
| `moirse profile repair` | By default, rebuild the current generation's sw tree and host links, prepare the runtime, then validate; `--runtime-only` only prepares the runtime. |
| `moirse profile doctor` | Check the Portalis layout, stores, runtime and host integration health. |
| `moirse profile config` | Show the current store unit configuration and status. |
| `moirse --version` | Print the installed Portalis version. |
| `moirse --help` | Show command help; `moirse <command> --help` shows options for one command. |

## Notes

- Root manages system-wide installations; user-scope software is managed by the corresponding user without `sudo`.
- The official installer checks the release checksum before installing.
- Dependencies are not installed on the host.
- Services associated with software stay disabled by default.

## Stores, generations and host links

- Stores are immutable: an upgrade or re-install creates a new store directory instead of modifying the old one, and old store directories are kept until pruned.
- The profile's current generation determines which store is active; old stores become collectible only after a generation wipe/prune followed by `moirse profile clean`.
- Host links: commands, systemd units, sysusers, tmpfiles and similar integration files are linked from the store to host paths. When host links change, systemd units are linked and a `daemon-reload` is attempted, but units are not automatically enabled or started; the user enables and starts them explicitly.
- Missing `/etc` configuration files are copied from the store to the host; existing host files are preserved, and unmodified defaults are updated during generation changes using three-way comparison.

## License

Portalis is released under the MIT License.
