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
sudo moirse upgrade ./app-2.0.tar.gz
```

两条命令都支持一次传入多个归档，例如
`moirse upgrade ./app-2.0.tar.gz ./tool-3.0.deb`。独立归档的检查可以并行；
真正修改安装状态的安装事务仍通过原有的锁和数据库执行。

源码归档支持自动生成基础 Recipe 并记录 SHA-256 pin。已有 Recipe 时，安装将使用其配置；哈希不匹配则拒绝安装。

Portalis 支持预构建归档。如需严格校验发布者签名，请启用 `security.require_signature = true`。默认情况下，未验证发布者签名的预构建归档会产生明确警告。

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
- 如需严格校验发布者签名，请启用 `security.require_signature = true`。默认情况下，未验证发布者签名的预构建归档会产生明确警告。

## 许可证

Portalis 采用 MIT 许可证。
