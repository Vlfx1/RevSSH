# RevSSH v0.3.0

[![CI](https://github.com/Vlfx1/RevSSH/actions/workflows/ci.yml/badge.svg)](https://github.com/Vlfx1/RevSSH/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-v0.3.0-blue)
[![License](https://img.shields.io/badge/license-MITNC--1.1%20%28Source--Available%29-orange)](LICENSE)

[English](README.md) | **简体中文**

RevSSH 是一套纯 Go 标准库实现、零第三方依赖的反向隧道控制面，面向无公网 IP 的 Windows、Linux 与 Android 设备远程运维及远程 ADB，适用于实验室/产线多台工控机与测试终端的安全接入。

## 概述

RevSSH 将数据面刻意保持最小：每台设备通过原生 OpenSSH `ssh -R`（Android 使用 SSHJ 隧道）主动出站，云端 OpenSSH 将最多 **254** 台设备汇聚到回环槽位 `127.0.1.1..254:2222`。Go 控制面负责身份、两步注册、审批、在线吊销、主机公钥查询、受限 shell 策略与 `ssh` 配置渲染，不代理应用字节。

最终形态是：设备无需公网 IP、不开放入站端口，云端仍可通过普通 `ssh <alias>` 会话访问；另设 `kind=adb` 路径，通过范围受限的 `revssh adb <alias>` 暴露已审批的 Android 设备。

## 架构

```mermaid
flowchart LR
    subgraph endpoints["无公网 IP 的设备"]
        PC["Windows / Linux<br/>revssh-client"]
        AND["Android<br/>dev.revssh.android"]
    end

    SSHD["云端 OpenSSH<br/>tunnel-r 账户"]
    POOL["回环槽位池<br/>127.0.1.1..254:2222"]
    OPS["云端运维终端<br/>ssh 别名 / revssh adb 别名"]
    CTRL["revssh 服务端<br/>台账、审批、吊销<br/>AuthorizedKeysCommand、受限 shell"]

    PC -->|"原生 ssh -R"| SSHD
    AND -->|"SSHJ -R"| SSHD
    SSHD --> POOL
    POOL --> OPS
    CTRL -.->|"AuthorizedKeysCommand"| SSHD
    OPS -.->|"审批 / 吊销 / 配置渲染"| CTRL
```

- **静态 Go 控制面。** 仅使用 Go 1.22+ 标准库，`CGO_ENABLED=0`，零第三方 Go 模块；运行时除系统 OpenSSH 数据面外无额外依赖。
- **单节点槽位上限。** 所有设备共用端口 `2222`，以回环地址区分，单节点硬上限为 **254** 个设备槽位（`127.0.1.1` 至 `127.0.1.254`）。
- **一机一密。** 设备 Ed25519 密钥在设备端现场生成，经受限 `fleet.key` 登记，只有显式审批后才可使用；吊销在线生效，无需改写 `authorized_keys`。
- **最小共享契约。** 两个 Go 二进制只共享 `code/internal/contract`，该包零 `init()`、零包级可变全局变量，并由冻结的 AST 声明白名单和依赖白名单机械约束。
- **最小权限传输账户。** `tunnel-r` 账户无 TTY、无 agent 转发、无 X11、禁密码认证；`PermitListen` 将每台设备限制在分配给它的回环槽位。
- **设备类型显式区分。** `kind=ssh` 设备进入 `ssh` 配置渲染与 `revssh exec`；`kind=adb` 设备从二者中排除，只能通过 `revssh adb` 访问。
- **主机身份稳定。** 渲染的 SSH 条目使用 `HostKeyAlias revssh-<alias>`，槽位变化时云端 `known_hosts` 记录仍跟随别名。

## 二进制与运行角色

| 组件 | 产物 / 目标 | 职责 |
|---|---|---|
| `revssh` | `linux/amd64`，约 4.2 MB | 云端控制面：设备台账、两步审批与在线吊销、`AuthorizedKeysCommand`、受限 shell、`ssh` 配置渲染，以及受限的 `revssh adb` 代理。 |
| `revssh-client` | `linux/amd64` 约 4.2 MB；`linux/arm64` 约 4.0 MB；`windows/amd64` 约 4.6 MB | 设备端薄客户端：`init` / `enroll` / `run` / `doctor` / `service`；原生 `ssh -R` 隧道；Windows Scheduled Task（`SYSTEM`，锁屏可自连）与 Linux `systemd` 开机自启。 |
| Android APK | `dev.revssh.android`，单 APK | 原生 Android 设备端：独立 `android/` Gradle 子工程、零 Termux、SSHJ + Bouncy Castle、Keystore AES-GCM 加密存储、51B `ssh-ed25519` 主机公钥常量时间钉扎、Shizuku UserService + 纯 Java 本地 ADB（`A_AUTH` / `A_STLS` TLS 1.3）、审批后 **≤60 s** 自动建立 `-R <slot>:2222:127.0.0.1:<adb_port>` 隧道，云端通过 `revssh adb <alias>` 访问。 |

Go 服务端与 Go 设备端客户端是硬隔离的静态二进制：服务端永不链接客户端包，客户端永不链接 server、gate、registry 或 sshconfig 包。Android 是独立 Gradle 工程，只消费线协议层面的注册与槽位契约，不引入任何 Go 服务端代码。

## 构建与 5 道机械发布门禁

使用仓库发布脚本构建 4 个 Go 产物：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1
```

脚本在干净暂存目录构建，只有产物身份、符号剥离、依赖、校验和与门禁全部通过后才发布 `dist/`。产物集合被严格限定为 4 个二进制加 `SHA256SUMS` 与 `BUILDINFO`。

在 Android 子工程目录构建并测试：

```bash
cd android
./gradlew testDebugUnitTest lintDebug checkLineBudget assembleDebug
```

`scripts/check_gates.ps1` 强制执行 5 道机械门禁：

| 门禁 | 检查项 | 发布不变量 |
|---|---|---|
| 1 | 依赖白名单 | 三个客户端目标只使用 client 与 contract 包；服务端永不依赖客户端。 |
| 2 | 成品防泄露与正向对照 | 三个客户端成品中 **13** 枚服务端特征针全部为 0；同批服务端成品必须每枚针均 `>0`，确保扫描器失效时无法假绿。 |
| 3 | 零篡改 | 不修改 Defender 排除项、不写注册表 `Run` 持久化；`schtasks` 仅允许出现在服务管理文件。 |
| 4 | 活跃文档一致性 | 活跃 README、部署、客户端指南与 Android 文档不得残留旧命令写法或旧产物名。 |
| 5 | Android N-0 隔离 | Android 源码、脚本与资源中零服务端包路径、零服务端特征针、零内部云端地址残留。 |

先运行带红锚自测的门禁，再运行独立的密钥门禁与负向安全探针：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\check_gates.ps1 -SelfTest
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\check_secrets.ps1
```

`check_gates.ps1 -SelfTest` 通过与真实门禁相同的代码路径注入失败用例，再执行真实门禁；没有 `dist/` 目录时可使用 `-SelfTestOnly`。`check_secrets.ps1` 同时扫描 Git 全历史与工作树中的私钥和敏感文件。云端宿主机上，`deploy/security_probes.sh` 提供带正向对照的认证与隧道隔离负向探针。

## 快速开始

### 1. 部署云端控制面

```bash
git clone https://github.com/Vlfx1/RevSSH.git
cd RevSSH
sudo bash deploy/install.sh --dry-run
sudo bash deploy/install.sh --binary /path/to/revssh-linux-amd64
sudo bash deploy/deploy_smoke.sh
revssh doctor
```

安装脚本会校验产物为服务端构建，备份并原子替换已安装二进制，部署 `tunnel-r` 的 SSH 策略并重载 `sshd`。请先执行 `--dry-run`，完整验收与回滚流程见 [deploy/README.md](deploy/README.md)。

### 2. 接入 Windows 或 Linux 设备

将 `revssh-client`、`client.json`、受限 `fleet.key` 与 `known_hosts` 放入同一个引导包目录。设备 Ed25519 私钥由 `init` 在本机生成，永不随引导包分发。

```powershell
# Windows 引导包目录
.\revssh-client.exe init
.\revssh-client.exe enroll
.\revssh-client.exe run
```

```bash
# Linux 引导包目录
./revssh-client init
./revssh-client enroll
./revssh-client run
```

在云端查看待审批请求，按指纹审批并指定别名，然后连接：

```bash
revssh pending
revssh approve <fingerprint> --alias <alias>
ssh <alias>
```

首次默认 `run` 会安装托管自启路径：Windows 以 `SYSTEM` 运行的 Scheduled Task（重启与锁屏后可自连），或 Linux `systemd` unit。使用 `revssh-client service install|status|start|stop|uninstall` 显式管理生命周期。引导字段、服务落点与升级规则见 [docs/guides/client-guide.md](docs/guides/client-guide.md)。

### 3. 接入 Android 并使用远程 ADB

从 `android/` 构建 debug APK，按 [docs/examples/](docs/examples/) 中的占位模板准备引导 JSON 并导入 App。App 在本机生成设备密钥，未审批时自动 `enroll`，不调用外部 `ssh` 或 `adb` 二进制。

```bash
# 云端宿主机
revssh pending
revssh approve <fingerprint> --alias <name> --kind adb --target-port 5555
revssh ls
revssh status
revssh adb <name> shell getprop ro.product.model
revssh adb <name> --disconnect
```

审批后，Android App 认领槽位并在 **≤60 s** 内建立 `-R <slot>:2222:127.0.0.1:<adb_port>`。云端命令范围刻意收紧：目标必须是已审批的 `kind=adb` 设备，serial 恒为 `<slot>:2222`，拒绝全局 ADB 参数与 ADB 生命周期子命令。引导包字段、Shizuku 与本地 ADB 边界、首次授权引导见 [android/README.md](android/README.md)。

## 关键安全与设计取舍

- **原生 OpenSSH，而非自造传输协议。** 数据面 100% 使用 `ssh -R`，认证、主机公钥校验、转发策略与熟悉的 `ssh <alias>` 工作流都留在 OpenSSH；RevSSH 只补充身份、审批、吊销与配置渲染控制面，从而缩小自定义攻击面并保持线协议可审计。
- **双端二进制隔离 + 正向对照扫描。** 服务端与设备端客户端是包图彼此独立的静态二进制。门禁 1 阻止依赖蔓延；门禁 2 扫描客户端成品中的服务端特征针，同时要求同批服务端成品命中每一枚针。扫描器若静默失效，发布直接失败，不会产生假绿。
- **零 Termux 的 SSHJ + Shizuku Android 客户端。** Android 客户端是原生单 APK，不是终端包装器。SSHJ 加显式注入的 Bouncy Castle 提供隧道；Android Keystore AES-GCM 保护落盘材料；51B `ssh-ed25519` 主机公钥以常量时间比较；Shizuku UserService 加纯 Java ADB 客户端（`A_AUTH` / `A_STLS` TLS 1.3）将本地 ADB 流量限制在 `127.0.0.1`。
- **Fail-closed 安全模型。** 未知指纹永不自动批准，黑名单密钥立即停止重试，主机公钥不匹配即中止，畸形引导包直接拒绝，缺少 `known_hosts`、`adb` 或必需权限时 fail-closed。发布链路还拒绝 Defender/注册表持久化篡改，强制活跃文档一致，并执行全历史密钥扫描与负向安全探针。

## 验证与测试

| 层面 | 命令 | 验证范围 |
|---|---|---|
| Go 单元测试 | `cd code && go test -race ./...` | **241** 项 Go 单元测试函数，覆盖服务端与设备端客户端各包。 |
| Android 单元测试 | `cd android && ./gradlew testDebugUnitTest` | **208** 项 Android JUnit 单元测试，覆盖隧道状态机、主机公钥钉扎、Keystore 存储、Shizuku 桥接与本地 ADB 协议行为。 |
| 机械发布门禁 | `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\check_gates.ps1 -SelfTest` | 全部 **5** 道门禁及其红锚自测。 |
| 密钥门禁 | `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\check_secrets.ps1` | Git 全历史与工作树的私钥、敏感文件扫描。 |
| 负向安全探针 | `sudo bash deploy/security_probes.sh ...` | 带正向对照的认证、转发与隔离负向探针。 |

## 文档

- [云端部署与验收](deploy/README.md)
- [设备接入与服务生命周期](docs/guides/client-guide.md)
- [Android 客户端与远程 ADB](android/README.md)
- [配置与引导包示例](docs/examples/)
- [许可证](LICENSE)

## 许可证

RevSSH 采用 **MITNC-1.1 (Source-Available License, not OSI Open Source)** 许可证。完整条款见 [LICENSE](LICENSE)。版权与署名：**Vlfx1**。
