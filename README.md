# Portalis

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru-RU.md)

## What it is

Portalis is an offline package manager for Linux. It installs software from local archives, activates files through links, and keeps snapshots so an installation can be rolled back. The installed command is `moirse`.

Portalis does not download packages or install dependencies automatically. Download the application archives yourself and install them explicitly.

## Requirements

- Linux on x86_64 or aarch64.
- Root access to install, update, or remove packages.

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

## Use

Install an application from a local archive:

```sh
sudo moirse install ./app-1.0.tar.gz
sudo moirse upgrade ./app-2.0.tar.gz
```

Both commands accept several archives in one invocation, for example
`moirse upgrade ./app-2.0.tar.gz ./tool-3.0.deb`. Independent archives may be
checked in parallel; state-changing install transactions still go through the
existing lock and database.

Source archives support automatic generation of a basic Recipe and a SHA-256 pin. If a Recipe already exists, installation uses its configuration; a hash mismatch causes the installation to be refused.

Prebuilt archives are supported. For strict publisher-signature verification, enable `security.require_signature = true`. By default, an archive without a verified publisher signature produces an explicit warning.

List installed packages:

```sh
moirse
```

Check installed files:

```sh
sudo moirse --verify
```

See the available commands:

```sh
moirse --help
```

## Notes

- Run installation and removal as root.
- The official installer checks the release signature and checksum before installing.
- Portalis only installs archives you provide. It does not fetch packages or dependencies for you.
- Files currently used by running processes can be replaced when the system shuts down.
- For strict publisher-signature verification, enable `security.require_signature = true`. By default, prebuilt archives without a verified publisher signature produce an explicit warning.

## License

Portalis is released under the MIT License.
