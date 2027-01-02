# Portalis

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru-RU.md)

## 这是什么

Portalis 是一个轻量级、受 Nix 启发的 Linux 软件包管理器，具有不可变的内容寻址 Store、原子 profile 代（generation）、回滚和软件包生命周期管理。它从本地归档安装软件，为软件命令创建宿主入口，并支持升级、回滚和删除。安装后的命令是 `moirse`。

预构建归档的依赖会随软件放入独立目录，不会安装到宿主机包管理器。源码归档会在独立目录中构建。安装时会提示随软件集成的服务，是否启用、禁用或删除由用户自行决定。

## 用户 Store

用户作用域使用 `--user`，在不具备 root 权限的情况下安装自包含软件。用户作用域的数据保存在 `~/.portalis/`，命令入口是 `~/.local/bin/` 中的普通 Store 符号链接。命令直接以当前用户权限运行，不提供沙箱或私有 home，也不提供网络或文件系统权限隔离。该作用域内的操作不会修改系统目录，也不会影响系统级软件环境。

用户作用域安装仅支持自包含软件，并拒绝以下内容：

- 携带 setuid 或 setgid 权限位的文件；
- 文件能力；
- systemd、sysusers、tmpfiles、udev、dbus、固件、内核模块、早期启动依赖及系统集成路径等系统级集成内容；
- 包含生命周期脚本、触发器或服务操作拦截的软件包。

系统级软件安装仍然需要 root 权限，并使用 `--system`。系统级 Store 文件保留软件包记录的属主、setuid/setgid 位和文件能力，使特权系统程序可以正常运行；用户作用域仍然拒绝这些内容。系统作用域下，本地提供的 DEB/RPM/Arch 预构建包可以安装进同一个 Store，使用当前宿主运行时并检查 ELF 共享库依赖；不兼容的包会在写入 Store 之前被拒绝。用户作用域的限制保持不变。跨格式生命周期脚本在 system scope 下使用当前宿主现有工具执行；当前机制无法完整处理的触发器或 hook 会在执行前被明确拒绝。

跨格式安装支持本地预构建包，但不保证所有包都能正常运行：不同发行版的生命周期脚本、宿主库和 ABI 可能不兼容。重要软件或系统级软件建议优先使用 Portalis 源码构建，或使用与宿主相同格式的软件包。

## 系统要求

- Linux，x86_64 或 aarch64。
- 系统级安装需要 root 权限。用户作用域内的操作不需要 root 权限。

## 安装

从官方发布页下载最新版本：

<https://github.com/saves24/portalis/releases/latest>

以 root 身份运行官方安装脚本：

```sh
curl -fsSL https://raw.githubusercontent.com/saves24/portalis/master/install.sh | sudo sh
```

显式安装最新版本：

```sh
curl -fsSL https://raw.githubusercontent.com/saves24/portalis/master/install.sh | sudo sh -s -- latest
```

安装指定版本时，传入版本号：

```sh
curl -fsSL https://raw.githubusercontent.com/saves24/portalis/master/install.sh | sudo sh -s -- <version>
```

安装完成后检查版本：

```sh
moirse --version
```

## 用户命令

Portalis 的所有用户命令都通过 `moirse` 提供：

| 命令 | 用途 |
| --- | --- |
| `moirse profile install ARCHIVE... --user` | 向用户 Store 安装一个或多个源码归档或预构建归档。 |
| `sudo moirse profile install ARCHIVE... --system` | 向系统 Store 安装一个或多个源码归档或预构建归档。 |
| `moirse profile upgrade ARCHIVE... --user` | 使用一个或多个归档升级用户 Store 中已安装的软件。 |
| `sudo moirse profile upgrade ARCHIVE... --system` | 使用一个或多个归档升级系统 Store 中已安装的软件。 |
| `moirse profile remove NAME --user` | 删除用户 Store 中某个软件名下的所有 Store；`moirse profile remove --all --user` 删除全部 Store。 |
| `sudo moirse profile remove NAME --system` | 删除系统 Store 中某个软件名下的所有 Store；`sudo moirse profile remove --all --system` 删除全部 Store。 |
| `moirse profile ls --user` | 列出用户 Store 中已安装的应用 Store 和命令入口。 |
| `sudo moirse profile ls --system` | 列出系统 Store 中已安装的应用 Store 和命令入口。 |
| `moirse profile which SOFTWARE --user` | 显示用户 Store 中某软件当前选中的已安装 Store。 |
| `sudo moirse profile which SOFTWARE --system` | 显示系统 Store 中某软件当前选中的已安装 Store。 |
| `moirse profile rollback NAME VERSION --user` | 将用户 Store 中的软件切换回某个归档版本。 |
| `sudo moirse profile rollback NAME VERSION --system` | 将系统 Store 中的软件切换回某个归档版本。 |
| `moirse profile clean --user` | 显示用户 Store 中可回收的 Store；`moirse profile clean --yes --user` 执行删除。 |
| `sudo moirse profile clean --system` | 显示系统 Store 中可回收的 Store；`sudo moirse profile clean --yes --system` 执行删除。 |
| `moirse profile generations --user` | 列出当前用户 profile 记录的代（generation）。 |
| `sudo moirse profile generations --system` | 列出当前系统 profile 记录的代（generation）。 |
| `moirse profile use [GENERATION] --user` | 默认将用户 profile 切换到上一代，或切换到指定编号的代。 |
| `sudo moirse profile use [GENERATION] --system` | 默认将系统 profile 切换到上一代，或切换到指定编号的代。 |
| `moirse profile wipe [KEEP] --user` | 删除用户 profile 的旧代，保留当前代外加最新的 KEEP 个旧代（默认 1；0 表示只保留当前代）。 |
| `sudo moirse profile wipe [KEEP] --system` | 删除系统 profile 的旧代，保留当前代外加最新的 KEEP 个旧代（默认 1；0 表示只保留当前代）。 |
| `moirse profile repair --user` | 重建并校验用户 profile 的当前代。 |
| `sudo moirse profile repair --system` | 重建并校验系统 profile 的当前代。 |
| `moirse profile doctor --user` | 检查用户作用域的 Portalis 布局、Store 和构建沙箱健康状况。 |
| `sudo moirse profile doctor --system` | 检查系统作用域的 Portalis 布局、Store 和宿主集成健康状况。 |
| `moirse profile config --user` | 显示用户作用域当前 Store 单元配置和状态。 |
| `sudo moirse profile config --system` | 显示系统作用域当前 Store 单元配置和状态。 |
| `moirse --version` | 显示当前安装的 Portalis 版本。 |
| `moirse --help` | 显示命令帮助；`moirse <command> --help` 显示单个命令选项。 |

## 注意事项

- root 管理系统级安装；用户作用域软件由对应用户在不使用 `sudo` 的情况下管理。
- 官方安装脚本会在安装前校验下载文件的 SHA-256 校验和。
- 依赖不会安装到宿主机。
- 随软件集成的服务默认不会启用。

## Store、代与宿主链接

- Store 是不可变的：升级或重装会创建新的 Store 目录而不修改旧目录，旧 Store 目录会一直保留直到被清理。
- profile 的当前代决定哪个 Store 处于活动状态；旧 Store 只有在执行代的 wipe/prune 之后再运行 `moirse profile clean --user`（或 `sudo moirse profile clean --system`）才会被回收。
- 宿主链接：命令、systemd 单元、sysusers、tmpfiles 等集成文件会从 Store 链接到宿主路径。宿主链接变化时会链接 systemd 单元并尝试执行 `daemon-reload`，但单元不会自动启用或启动；由用户自行显式启用和启动。
- 缺失的 `/etc` 配置文件会从 Store 复制到宿主机；宿主已有配置会保留，未修改的旧默认值在 generation 切换时按三向比较更新。

## 许可证

Portalis 采用 MIT 许可证。
