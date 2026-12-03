# Portalis

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru-RU.md)

## 概述

Portalis 是面向自建 Linux 系统的离线、哈希锁定软件包管理器。它可从源码归档构建软件包，也可导入预构建归档；安装完成后，可通过快照回滚。

Portalis 不访问网络，也不自动安装依赖。构建与安装参数由 recipe 提供。每次安装均生成一个可回滚的快照，`moirse --verify` 用于检查已安装文件的完整性。

## 特性

- 不可变包存储：每个软件包使用独立存储，相同输入复用同一份产物。
- 链接激活：安装、升级、删除和回滚通过链接切换完成，不改动已发布文件。
- 快照回滚：每次安装生成快照；`moirse rollback <id>` 恢复旧软件包集合。
- 完整性校验：每个已激活文件都有哈希记录；`moirse --verify` 检查安装后的变化。
- 签名验证：支持 Ed25519 manifest 签名和受信公钥，可要求软件包必须通过验证。
- 构建隔离：源码包在受限环境中构建，默认不允许联网；优先使用 bubblewrap，缺少时使用 Landlock，两者都不可用时停止构建。
- 资源限制：构建步骤受超时、内存、文件大小和打开文件数限制，可通过配置调整。
- 延迟激活：运行中进程使用的文件不会直接替换，而是在关机时应用。
- 路径清理：构建产物中的构建机路径会被重写，避免带入安装结果。

## 构建隔离

源码构建在独立环境中进行。工具链和系统目录只读，只有源码树、暂存目录和 recipe 声明的路径可写。

构建默认不允许访问网络；只有 recipe 设置 `build.network = true` 时才开放。隔离优先使用 bubblewrap；没有 bubblewrap 时使用 Landlock；两者都不可用时拒绝构建。普通用户不需要手动选择隔离方式，Portalis 会自动处理。

## 工作机制

1. 解析归档：Portalis 先查找匹配的 recipe。源码归档没有匹配项时，会生成基础 recipe 并停止安装，等待检查；预构建归档直接导入。
2. 构建或导入：源码包在隔离环境中构建；预构建包只导入已有文件。
3. 写入存储：产物写入独立存储，系统通过链接激活，不复制文件。
4. 记录快照：每次安装生成快照，用于校验或回滚。

## 安装

官方安装脚本根据主机架构选择发布包，并校验签名与校验和。请以 root 身份运行：

```sh
curl -fsSL https://raw.githubusercontent.com/saves24/portalis/master/install.sh | sudo sh
```

安装最新版本：

```sh
curl -fsSL https://raw.githubusercontent.com/saves24/portalis/master/install.sh | sudo sh -s -- latest
```

安装指定版本时，将 `0.1.2` 替换为目标版本：

```sh
curl -fsSL https://raw.githubusercontent.com/saves24/portalis/master/install.sh | sudo sh -s -- 0.1.2
```

安装完成后，可运行 `moirse --version` 检查版本。

安装脚本需要 `curl` 或 `wget`、`openssl` 3、`tar`、`gzip` 和 `sha256sum`。普通安装无需其他组件。

## 安装应用

从归档安装应用：

```sh
sudo moirse install ./app-1.0.tar.gz
```

预构建归档将直接导入。源码归档需要匹配的 recipe；若无匹配项，Portalis 将生成基础 recipe 并停止安装，待检查后再执行安装。

## 管理应用

| 命令 | 用途 |
| --- | --- |
| `moirse` | 列出已安装软件包 |
| `moirse ls` | 列出软件包；配合 `--container` 时列出应用容器 |
| `moirse --show <package>` | 显示版本、大小、依赖和被依赖关系 |
| `moirse --file <path>` | 查询拥有指定路径的软件包 |
| `moirse config set <archive\|directory>` | 为归档或项目目录生成声明 recipe |
| `moirse remove <package>` | 解除软件包链接 |
| `moirse remove <package> --purge` | 解除链接并删除存储 |
| `moirse --history` | 列出快照 |
| `moirse rollback <id>` | 恢复到指定快照 |
| `moirse --verify` | 检查已安装文件与记录是否一致 |
| `moirse doctor` | 检查数据库、存储、链接和恢复记录 |
| `moirse clean [--yes]` | 清理旧日志、无引用存储和过期备份 |

`moirse clean` 默认仅报告计划，不加 `--yes` 不会删除内容。`moirse remove` 在另一已安装软件包依赖目标包时将拒绝执行，`--force` 可跳过该检查。存储仍被运行中进程使用时，`remove --purge` 也将拒绝，`--force` 可跳过。

## 应用容器

应用容器从宿主已安装的软件包中取用所需文件和库，组装成独立的运行环境。它适合依赖宿主库、但不应改动宿主系统的应用。容器文件不会链接到宿主系统；容器通过 bubblewrap 启动，因此需要安装 bubblewrap。

| 命令 | 用途 |
| --- | --- |
| `moirse install --container <archive>` | 从源码归档或预构建 Debian 包创建容器 |
| `moirse ls --container` | 列出容器 |
| `moirse switch --container <software>@<id>` | 将裸命令切换到指定容器 |
| `moirse which --container <software>` | 列出容器 selector，并标出当前裸入口 |
| `moirse remove --container <software>@<id>` | 删除指定容器及其启动器 |
| `moirse clean --container` | 清理不活动容器；不加 `--yes` 时仅预览 |

每个容器均生成形如 `<name>@<short-id>` 的启动器，可直接运行。容器权限可通过 `moirse permissions` 管理，使用 `moirse permissions --help` 查看具体操作。

## 配置

配置文件为 `/etc/portalis/config.port`。缺少的键使用默认值。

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

| 键 | 默认值 | 含义 |
| --- | --- | --- |
| `security.require_signature` | `false` | 拒绝无法使用受信密钥验证的 manifest；仅代表本机信任，不代表上游来源 |
| `maintenance.retain_generations` | `5` | 回收回滚数据前保留的快照数量 |
| `maintenance.backup_retention_days` | `30` | 被替代备份可删除前的保留天数 |
| `maintenance.stale_build_age_seconds` | `3600` | 未完成构建工作区可删除的秒数 |
| `maintenance.build_logs_per_package` | `50` | 每个软件包保留的构建日志数量 |
| `build.scrub_paths` | `true` | 重写暂存文件中的构建机路径 |
| `build.jobs` | 未设置 | 并行构建任务数；未设置时为可用核心数的一半 |
| `build.limit_memory_mb` | 未设置 | 地址空间上限，单位 MiB；未设置时为宿主内存的一半 |
| `build.limit_file_mb` | 未设置 | 单文件大小上限，单位 MiB；未设置时为工作区可用空间的一半 |
| `build.limit_cpu_seconds` | 未设置 | CPU 时间上限；未设置时不限制 |
| `build.limit_open_files` | 未设置 | 打开文件数上限；未设置时为硬限制的一半 |
| `build.limit_processes` | 未设置 | 按 UID 统计的进程数上限；未设置时为硬限制的一半 |

值为 `0` 将移除对应上限。`build.jobs = 0` 使用默认线程数。配置格式错误将中止安装，不会放宽限制。

## Recipe

recipe 是描述源码包如何构建和安装的文本文件。最简单的做法是先生成一份，再按需修改。

### 编写步骤

1. 生成初始 recipe：

```sh
moirse config set ./app-1.0.tar.gz
```

2. 打开归档旁生成的 `.port` 文件。
3. 确认以下必填项：
   - `package.name`：软件包名
   - `package.version`：版本号
   - `source.file`：归档文件名
   - `source.sha256`：归档的 SHA-256
4. 选择构建方式并填写 `build.system`：
   - 有 `configure`：`autotools`
   - 有 `meson.build`：`meson`
   - 有 `Cargo.toml`：`cargo`
   - 其他情况：`custom`
5. 再次安装归档：

```sh
sudo moirse install ./app-1.0.tar.gz
```

归档的 SHA-256 可通过以下命令获得：

```sh
sha256sum ./app-1.0.tar.gz
```

### 示例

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

### 常用键

| 键 | 填写方式 |
| --- | --- |
| `package.name` | 软件包名，必填 |
| `package.version` | 版本号，必填 |
| `package.depends` | 依赖包名，多个用逗号分隔 |
| `source.file` | 源码归档文件名，必填 |
| `source.sha256` | 归档的 SHA-256，必填 |
| `build.system` | `autotools`、`meson`、`cargo` 或 `custom` |
| `build.args` | 传给构建系统的参数，多个用逗号分隔 |
| `build.cflags` | C 编译器参数 |
| `build.network` | 构建需要联网时设为 `true`，默认不允许 |
| `install.prefix` | 安装前缀，通常为 `/usr` |
| `check.command` | 构建完成后用于自检的命令 |
| `check.timeout` | 自检超时时间，单位秒 |
| `files.preserve` | 首次安装后不再覆盖的配置文件路径 |

`build.args` 的写法取决于构建系统：`autotools` 追加到 `./configure`，`meson` 追加到 `meson setup`，`cargo` 传给 cargo，`custom` 的每条命令单独在 shell 中执行。

键和值每行写一个，`#` 后为注释。值中含逗号或 `#` 时用引号包住。未知键会被拒绝。

## 安全与检查

- 官方安装脚本将校验发布归档的签名和校验和。归档中的 `release.pub` 仅用于检查归档内部一致性，不是独立的信任锚。
- 设置 `security.require_signature = true` 后，无法使用受信密钥验证的软件包将被拒绝。该检查仅代表本机信任，不代表上游来源。
- 签名密钥必须由 root 持有，且仅所有者可读（`chmod 600`）。
- 修改系统后，运行 `moirse --verify` 检查文件、存储和未完成的恢复记录。
- 安装和激活会拒绝写入受保护的系统路径。导入归档中的 setuid 或 setgid 位默认拒绝，仅在 recipe 中显式记录后才会保留。
- 运行中进程映射的文件不会原地替换，相关操作将暂存到关机时执行。

## 许可证

Portalis 源码采用 MIT 许可证。
