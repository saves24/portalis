# Portalis

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru-RU.md)

## 这是什么

Portalis 是 Linux 上的离线软件包管理器。它从本地归档安装软件，通过链接激活文件，并保留快照，以便回滚安装。安装后的命令是 `moirse`。

Portalis 不下载软件包，也不自动安装依赖。软件包需要用户自行下载，然后显式安装。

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

## 使用

从本地归档安装软件：

```sh
sudo moirse install ./app-1.0.tar.gz
```

源码归档需要匹配的 recipe。找不到 recipe 时，Portalis 会生成一份基础 recipe 并停止安装，便于检查后再次执行。预构建归档也需要 recipe 显式允许。

列出已安装软件：

```sh
moirse
```

检查已安装文件：

```sh
sudo moirse --verify
```

查看可用命令：

```sh
moirse --help
```

## 注意事项

- 安装和删除软件需要 root 权限。
- 官方安装脚本会在安装前校验发布签名和校验和。
- Portalis 只安装用户提供的归档，不会自动获取软件包或依赖。
- 运行中进程正在使用的文件，可能在系统关机时才完成替换。
- 未验证的预构建归档默认拒绝，只有本地 recipe 明确允许时才会安装。

## 许可证

Portalis 采用 MIT 许可证。
