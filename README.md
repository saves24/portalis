# Portalis

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru-RU.md)

## Overview

Portalis is an offline, hash-locked package manager for self-built Linux systems. It can build packages from source archives or import prebuilt archives. After installation, snapshots can be rolled back.

Portalis does not access the network and does not install dependencies automatically. Build and installation parameters are supplied by recipes. Each installation creates a rollback snapshot; `moirse --verify` checks the integrity of installed files.

## Features

- Immutable package storage: each package has its own store, and identical inputs reuse the same artifact.
- Link activation: installation, upgrade, removal, and rollback switch links without modifying published files.
- Snapshot rollback: every installation creates a snapshot; `moirse rollback <id>` restores an earlier package set.
- Integrity checks: every activated file has a recorded hash; `moirse --verify` checks for changes after installation.
- Signature verification: Ed25519 manifest signatures and trusted public keys are supported, and packages can be required to pass verification.
- Build isolation: source packages are built in a restricted environment with no network by default. Bubblewrap is preferred, Landlock is the fallback, and the build stops when neither is available.
- Resource limits: build steps are limited by timeout, memory, file size, and open files, and the limits are configurable.
- Deferred activation: files used by running processes are not replaced in place; they are applied at shutdown.
- Path scrubbing: build-host paths in build output are rewritten so they do not enter the installed result.

## Build isolation

Source builds run in an isolated environment. The toolchain and system directories are read-only; only the source tree, staging directory, and paths declared by the recipe are writable.

Builds cannot access the network by default. Network access is allowed only when the recipe sets `build.network = true`. Isolation uses bubblewrap when available and Landlock otherwise. The build is refused when neither is available. Users do not need to choose an isolation mechanism; Portalis selects it automatically.

## How it works

1. Resolve the archive: Portalis looks for a matching recipe. If a source archive has no match, it generates a basic recipe and stops for review. A prebuilt archive is imported directly.
2. Build or import: source packages are built in the isolated environment; prebuilt packages only import existing files.
3. Write the store: the result is written to an independent store, and the system is activated through links rather than file copies.
4. Record a snapshot: every installation creates a snapshot for verification or rollback.

## Installation

The official installer selects the release archive for the host architecture and verifies its signature and checksum. Run it as root:

```sh
curl -fsSL https://raw.githubusercontent.com/saves24/portalis/master/install.sh | sudo sh
```

To install the latest release:

```sh
curl -fsSL https://raw.githubusercontent.com/saves24/portalis/master/install.sh | sudo sh -s -- latest
```

To install a specific version, replace `0.1.2` with the target version:

```sh
curl -fsSL https://raw.githubusercontent.com/saves24/portalis/master/install.sh | sudo sh -s -- 0.1.2
```

After installation, run `moirse --version` to check the version.

The installer requires `curl` or `wget`, `openssl` 3, `tar`, `gzip`, and `sha256sum`. A normal installation needs no other components.

## Installing applications

Install an application from an archive:

```sh
sudo moirse install ./app-1.0.tar.gz
```

A prebuilt archive is imported directly. A source archive needs a matching recipe. If no recipe matches, Portalis generates a basic recipe and stops the installation so the recipe can be reviewed before the next attempt.

## Managing applications

| Command | Purpose |
| --- | --- |
| `moirse` | List installed packages |
| `moirse ls` | List packages; with `--container`, list application containers |
| `moirse --show <package>` | Show version, size, dependencies, and dependents |
| `moirse --file <path>` | Find the package that owns a path |
| `moirse config set <archive\|directory>` | Generate a declaration recipe for an archive or project directory |
| `moirse remove <package>` | Remove a package's links |
| `moirse remove <package> --purge` | Remove links and delete the store |
| `moirse --history` | List snapshots |
| `moirse rollback <id>` | Restore a specific snapshot |
| `moirse --verify` | Check installed files against their records |
| `moirse doctor` | Check the database, stores, links, and recovery records |
| `moirse clean [--yes]` | Clean old logs, unreferenced stores, and expired backups |

`moirse clean` only reports its plan by default and deletes nothing without `--yes`. `moirse remove` refuses to remove a package while another installed package depends on it; `--force` skips that check. `remove --purge` also refuses while a running process uses the store; `--force` skips that check.

## Application containers

An application container uses files and libraries from packages already installed on the host to assemble an isolated runtime. It is intended for applications that need host libraries without modifying the host system. Container files are not linked into the host system. Containers start through bubblewrap, so bubblewrap must be installed.

| Command | Purpose |
| --- | --- |
| `moirse install --container <archive>` | Create a container from a source archive or a prebuilt Debian package |
| `moirse ls --container` | List containers |
| `moirse switch --container <software>@<id>` | Point the bare command at a container |
| `moirse which --container <software>` | List container selectors and mark the active bare entry |
| `moirse remove --container <software>@<id>` | Remove a container and its launchers |
| `moirse clean --container` | Clean inactive containers; preview without `--yes` |

Each container gets a launcher named `<name>@<short-id>` and can be run directly. Container permissions are managed with `moirse permissions`; run `moirse permissions --help` for the available operations.

## Configuration

The configuration file is `/etc/portalis/config.port`. Missing keys use their defaults.

```text
security.require_signature = true

maintenance.retain_generations = 5
maintenance.backup_retention_days = 30
maintenance.stale_build_age_seconds = 3600
maintenance.build_logs_per_package = 50

build.scrub_paths = true

build.jobs = 4
build.limit_memory_mb = 4096
build.limit_file_mb = 2048
build.limit_cpu_seconds = 3600
build.limit_open_files = 1024
build.limit_processes = 256
```

| Key | Default | Meaning |
| --- | --- | --- |
| `security.require_signature` | `false` | Refuse manifests that do not verify with a trusted key; this is local trust, not upstream provenance |
| `maintenance.retain_generations` | `5` | Number of snapshots retained before rollback data is reclaimed |
| `maintenance.backup_retention_days` | `30` | Retention period for superseded backups before deletion |
| `maintenance.stale_build_age_seconds` | `3600` | Age after which an unfinished build workspace may be deleted |
| `maintenance.build_logs_per_package` | `50` | Number of build logs kept per package |
| `build.scrub_paths` | `true` | Rewrite build-host paths in staged files |
| `build.jobs` | unset | Parallel build jobs; unset means half of the available cores |
| `build.limit_memory_mb` | unset | Address-space limit in MiB; unset means half of host memory |
| `build.limit_file_mb` | unset | Per-file size limit in MiB; unset means half of free workspace space |
| `build.limit_cpu_seconds` | unset | CPU-time limit; unset means no limit |
| `build.limit_open_files` | unset | Open-file limit; unset means half of the hard limit |
| `build.limit_processes` | unset | Per-UID process limit; unset means half of the hard limit |

A value of `0` removes the corresponding limit. `build.jobs = 0` uses the default thread count. A malformed configuration stops the installation instead of relaxing the limit.

## Recipe

A recipe is a text file that describes how to build and install a source package. The simplest approach is to generate one and then edit it.

### Writing steps

1. Generate an initial recipe:

```sh
moirse config set ./app-1.0.tar.gz
```

2. Open the `.port` file created next to the archive.
3. Confirm these required fields:
   - `package.name`: package name
   - `package.version`: version number
   - `source.file`: archive file name
   - `source.sha256`: archive SHA-256
4. Choose a build system and set `build.system`:
   - `configure` present: `autotools`
   - `meson.build` present: `meson`
   - `Cargo.toml` present: `cargo`
   - otherwise: `custom`
5. Install the archive again:

```sh
sudo moirse install ./app-1.0.tar.gz
```

Obtain the archive SHA-256 with:

```sh
sha256sum ./app-1.0.tar.gz
```

### Example

```text
package.name = app
package.version = 1.0
package.depends = libfoo, libbar

source.file = app-1.0.tar.gz
source.sha256 = 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

build.system = autotools
build.args = --disable-static
build.cflags = -O2

install.prefix = /usr
check.command = app --version
```

### Common keys

| Key | How to fill it in |
| --- | --- |
| `package.name` | Package name; required |
| `package.version` | Version number; required |
| `package.depends` | Dependency names, separated by commas |
| `source.file` | Source archive file name; required |
| `source.sha256` | Archive SHA-256; required |
| `build.system` | `autotools`, `meson`, `cargo`, or `custom` |
| `build.args` | Arguments passed to the build system, separated by commas |
| `build.cflags` | C compiler flags |
| `build.network` | Set to `true` when the build needs network access; default is denied |
| `install.prefix` | Installation prefix, normally `/usr` |
| `check.command` | Self-check command run after the build |
| `check.timeout` | Self-check timeout in seconds |
| `files.preserve` | Configuration paths that are not overwritten after the first installation |

The form of `build.args` depends on the build system: `autotools` appends them to `./configure`, `meson` appends them to `meson setup`, `cargo` passes them to cargo, and `custom` runs each entry separately in a shell.

Write one key and value per line; `#` starts a comment. Wrap values in quotes when they contain commas or `#`. Unknown keys are rejected.

## Security and checks

- The official installer verifies the release archive signature and checksum. The `release.pub` file inside the archive only checks internal consistency; it is not an independent trust anchor.
- With `security.require_signature = true`, packages that cannot be verified with a trusted key are refused. This check represents local trust, not upstream provenance.
- The signing key must be owned by root and readable only by its owner (`chmod 600`).
- After changing the system, run `moirse --verify` to check files, stores, and unfinished recovery records.
- Installation and activation refuse writes to protected system paths. Imported archives with setuid or setgid bits are refused by default; those bits are retained only when a recipe declares them.
- Files mapped by running processes are not replaced in place; the operation is staged until shutdown.

## License

Portalis source is MIT.
