# Portalis

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru-RU.md)

## 这是什么

Portalis 是一个轻量级、受 Nix 启发的 Linux 软件包管理器，具有不可变的内容寻址 Store、原子 profile 代（generation）、回滚和沙箱化的软件包生命周期管理。它从本地归档安装软件，为软件命令创建宿主入口，并支持升级、回滚和删除。安装后的命令是 `moirse`。

预构建归档的依赖会随软件放入独立目录，不会安装到宿主机包管理器。源码归档会在独立目录中构建。安装时会提示随软件集成的服务，是否启用、禁用或删除由用户自行决定。

## 用户容器

普通用户作用域用于在不具备 root 权限的情况下安装并运行自包含软件。用户作用域的数据保存在 `~/.portalis/`，命令启动器安装至 `~/.local/bin/`。该作用域内的操作不会修改系统目录，也不会影响系统级软件环境。

用户容器是基于同一 Store、profile generation 与 `current` 代视图运行的沙箱化 Store View，并非独立的容器镜像。标准系统安装提供 root 所有且不携带 setuid 位的 `/portalis/runtime/pstratum-sandbox`。用户作用域命令使用 `~/.portalis/runtime/pstratum`，该路径通常指向上述运行时；在 AppArmor 限制非特权用户命名空间的系统上，还需要对应的 `portalis-user-pstratum` AppArmor 配置。

每个软件的私有 home 位于 `~/.portalis/containers/<software>/home`。执行权限读取自 Store manifest 的 `runtime` 字段，可声明 `network`、`home`、`host_paths` 与 `runtime_dir`。软件包可在归档根目录包含 `.portalis-runtime.json`，用于声明这些 `manifest.runtime` 权限；安装时会校验该文件并将最终策略写入 Store manifest，权限文件无效时安装失败。系统级集成仅支持在系统作用域中安装。

用户作用域安装仅支持自包含软件，并拒绝以下内容：

- 携带 setuid 或 setgid 权限位的文件；
- 文件能力；
- systemd、sysusers、tmpfiles、udev、dbus、固件、内核模块、早期启动依赖及系统集成路径等系统级集成内容；
- 包含生命周期脚本、触发器或服务操作拦截的软件包。

系统级软件安装仍然需要 root 权限。

## 系统要求

- Linux，x86_64 或 aarch64。
- 系统级安装需要 root 权限。在系统运行时已安装的前提下，用户作用域内的操作不需要 root 权限。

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
| `moirse profile remove NAME` | 删除某个软件名下的所有 Store；`moirse profile remove --all` 删除全部 Store。 |
| `moirse profile ls` | 列出已安装的应用 Store 和命令入口。 |
| `moirse profile which SOFTWARE` | 显示某软件当前选中的已安装 Store。 |
| `moirse profile rollback NAME VERSION` | 将软件切换回某个归档版本。 |
| `moirse profile clean` | 显示可回收的 Store；`moirse profile clean --yes` 执行删除。 |
| `moirse profile generations` | 列出当前 profile 记录的代（generation）。 |
| `moirse profile use [GENERATION]` | 默认切换到上一代，或切换到指定编号的代。 |
| `moirse profile wipe [KEEP]` | 删除旧的代，保留当前代外加最新的 KEEP 个旧代（默认 1；0 表示只保留当前代）。 |
| `moirse profile repair` | 默认重建当前代的 sw 树和宿主链接、准备运行时，然后进行校验；`--runtime-only` 仅准备运行时。 |
| `moirse profile doctor` | 检查 Portalis 布局、Store、运行时和宿主集成健康状况。 |
| `moirse profile config` | 显示当前 Store 单元配置和状态。 |
| `moirse --version` | 显示当前安装的 Portalis 版本。 |
| `moirse --help` | 显示命令帮助；`moirse <command> --help` 显示单个命令选项。 |

## 注意事项

- root 管理系统级安装；用户作用域软件由对应用户在不使用 `sudo` 的情况下管理。
- 官方安装脚本会在安装前校验下载文件的 SHA-256 校验和。
- 依赖不会安装到宿主机。
- 随软件集成的服务默认不会启用。

## Store、代与宿主链接

- Store 是不可变的：升级或重装会创建新的 Store 目录而不修改旧目录，旧 Store 目录会一直保留直到被清理。
- profile 的当前代决定哪个 Store 处于活动状态；旧 Store 只有在执行代的 wipe/prune 之后再运行 `moirse profile clean` 才会被回收。
- 宿主链接：命令、systemd 单元、sysusers、tmpfiles 等集成文件会从 Store 链接到宿主路径。宿主链接变化时会链接 systemd 单元并尝试执行 `daemon-reload`，但单元不会自动启用或启动；由用户自行显式启用和启动。
- 缺失的 `/etc` 配置文件会从 Store 复制到宿主机；宿主已有配置会保留，未修改的旧默认值在 generation 切换时按三向比较更新。

## 许可证

Portalis 采用 MIT 许可证。
