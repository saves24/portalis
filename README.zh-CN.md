# Portalis

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru-RU.md)

## 这是什么

Portalis 是 Linux 上的软件包管理器。它从本地归档安装软件，为软件命令创建宿主入口，并支持升级、回滚和删除。安装后的命令是 `moirse`。

预构建归档的依赖会随软件放入独立目录，不会安装到宿主机包管理器。源码归档会在独立目录中构建。安装时会提示随软件集成的服务，是否启用、禁用或删除由用户自行决定。

## 系统要求

- Linux，x86_64 或 aarch64。
- 安装、更新或删除软件时需要 root 权限。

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
| `moirse install ARCHIVE...` | 安装一个或多个源码归档或预构建归档（需要 root）。 |
| `moirse upgrade ARCHIVE...` | 使用一个或多个归档升级已安装软件（需要 root）。 |
| `moirse remove NAME` | 删除某个软件名下的所有 Store；`moirse remove all` 删除全部 Store（需要 root）。 |
| `moirse ls` | 列出已安装的应用 Store 和命令入口。 |
| `moirse which SOFTWARE` | 显示某软件当前选中的已安装 Store。 |
| `moirse rollback SOFTWARE VERSION` | 将软件切换回某个归档版本（需要 root）。 |
| `moirse clean` | 显示可删除的非活动 Store；`sudo moirse clean --yes` 执行删除（带 `--yes` 时需要 root）。 |
| `moirse doctor` | 检查 Portalis 布局、Store、运行时和宿主集成健康状况。 |
| `moirse config` | 显示当前 Store 单元配置和状态。 |
| `moirse --version` | 显示当前安装的 Portalis 版本。 |
| `moirse --help` | 显示命令帮助；`moirse <command> --help` 显示单个命令选项。 |

## 注意事项

- 安装和删除软件需要 root 权限。
- 官方安装脚本会在安装前校验下载文件的 SHA-256 校验和。
- 依赖不会安装到宿主机。
- 随软件集成的服务默认不会启用。

## 许可证

Portalis 采用 MIT 许可证。
