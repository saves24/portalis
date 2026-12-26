# Portalis

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru-RU.md)

## 这是什么

Portalis 是面向嵌入式系统和服务器系统的轻量级 Linux 软件包管理器。它从本地归档安装软件，为软件命令创建宿主入口，并支持升级、回滚和删除。安装后的命令是 `moirse`。

预构建归档的依赖会随软件放入独立目录，不会安装到宿主机包管理器。源码归档会在独立目录中构建。安装时会提示随软件集成的服务，是否启用、禁用或删除由用户自行决定。

## 用户容器

普通用户作用域用于在不具备 root 权限的情况下安装并运行可独立运行的软件。用户容器数据统一存储于 `~/.portalis/`，命令入口安装至 `~/.local/bin/`。用户作用域安装不会修改系统目录，也不会影响系统级软件环境。

用户容器仅用于安装和运行可独立运行的软件，不支持以下内容：

- 具有 setuid/setgid 权限的文件；
- 文件能力（File Capabilities）；
- 依赖 systemd、sysusers、tmpfiles 等机制进行系统级集成的软件；
- 包含软件包生命周期钩子的安装包。

系统级软件安装仍需要 root 权限。

## 系统要求

- Linux，x86_64 或 aarch64。
- 系统级安装需要 root 权限；普通用户可在无需 root 权限的情况下使用用户容器。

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
| `moirse profile install ARCHIVE...` | 安装一个或多个源码归档或预构建归档。 |
| `moirse profile upgrade ARCHIVE...` | 使用一个或多个归档升级已安装软件。 |
| `moirse profile remove NAME` | 删除某个软件名下的所有 Store；`moirse profile remove --all` 删除全部 Store，`moirse profile remove all` 只删除名为 all 的软件。 |
| `moirse profile ls` | 列出已安装的应用 Store 和命令入口。 |
| `moirse profile which SOFTWARE` | 显示某软件当前选中的已安装 Store。 |
| `moirse profile rollback NAME VERSION` | 将软件切换回某个归档版本。 |
| `moirse profile clean` | 显示可回收的 Store；`moirse profile clean --yes` 执行删除。 |
| `moirse profile generations` | 列出系统 profile 记录的代（generation）。 |
| `moirse profile use [GENERATION]` | 默认切换到上一代，或切换到指定编号的代。 |
| `moirse profile wipe [KEEP]` | 删除旧的代，保留当前代外加最新的 KEEP 个旧代（默认 1；0 表示只保留当前代）。 |
| `moirse profile repair` | 重建当前代的 sw 树和宿主链接，并进行校验。 |
| `moirse profile doctor` | 检查 Portalis 布局、Store、运行时和宿主集成健康状况。 |
| `moirse profile config` | 显示当前 Store 单元配置和状态。 |
| `moirse --version` | 显示当前安装的 Portalis 版本。 |
| `moirse --help` | 显示命令帮助；`moirse <command> --help` 显示单个命令选项。 |

## 注意事项

- root 管理系统级安装；普通用户无需 sudo 管理自己的用户容器。
- 官方安装脚本会在安装前校验下载文件的 SHA-256 校验和。
- 依赖不会安装到宿主机。
- 随软件集成的服务默认不会启用。

## Store、代与宿主链接

- Store 是不可变的：升级或重装会创建新的 Store 目录而不修改旧目录，旧 Store 目录会一直保留直到被清理。
- profile 的当前代决定哪个 Store 处于活动状态；旧 Store 只有在执行代的 wipe/prune 之后再运行 `moirse profile clean` 才会被回收。
- 宿主链接：命令、systemd 单元、sysusers、tmpfiles 等集成文件会从 Store 链接到宿主路径。宿主链接变化时会链接 systemd 单元并尝试执行 `daemon-reload`，但单元不会自动启用或启动；由用户自行显式启用和启动。
- `/etc` 配置文件保留在 Store 内，不会自动映射或覆盖到宿主机，也没有完整的 config-protect 实现。

## 许可证

Portalis 采用 MIT 许可证。
