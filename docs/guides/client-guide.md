# RevSSH 客户端指南（v0.2.0）

本指南面向**设备端**运维：如何用 `revssh-client` 把一台 Windows PC 或 Linux 主机接入 RevSSH 设备池，
如何用引导包 + `client.json` 做到"换机器只改配置"，以及无人值守开机自启的日常运维与安全注意事项。
云端部署请看 [`deploy/README.md`](../../deploy/README.md)。

> 所有命令行细节以 `revssh-client <命令> --help` 的实际输出为准；本文描述的是 v0.2.0 的契约。

---

## 1. 双二进制与职责边界

v0.2.0 起 RevSSH 拆成两个互不包含的独立二进制：

| 二进制 | 跑在哪 | 做什么 |
|---|---|---|
| `revssh` | 云端 | 设备台账、审批/吊销、`AuthorizedKeysCommand`、受限 shell、云端 `ssh` 配置渲染 |
| `revssh-client` | 设备端 | `init` / `enroll` / `run` / `doctor` / `service` |

`revssh-client` 是一个只依赖系统 OpenSSH 的薄客户端：它**不包含任何服务端代码**（构建流水线用
依赖白名单、AST 声明白名单与成品字节扫描三道门禁机械保证），数据面完全由原生的 `ssh -R` 完成。

| 子命令 | 作用 |
|---|---|
| `init` | 幂等生成设备 Ed25519 私钥并收紧权限（已存在则只校验） |
| `enroll` | 用受限的 `fleet.key` 把设备公钥登记到云端（进入待审批） |
| `run` | 解析槽位并维持反向隧道；默认模式下启动前做**一次**开机自启检查与按需注册 |
| `doctor` | 检查 ssh 可执行文件/版本、私钥权限、本地目标与云端可达性 |
| `service` | 开机自启的显式生命周期：`install` / `uninstall` / `status` / `start` / `stop` |

---

## 2. 获取与校验二进制

发布包来自 `scripts\build.ps1` 产出的 `dist/`：

```
revssh-client-windows-amd64.exe   revssh-client-linux-amd64   revssh-client-linux-arm64
SHA256SUMS                        BUILDINFO
```

分发到目标机之前先核对哈希（`SHA256SUMS` 为标准的 `sha256sum` 文本格式）：

```powershell
# Windows
Get-FileHash .\revssh-client-windows-amd64.exe -Algorithm SHA256 | Format-List Hash
Get-Content .\SHA256SUMS | Select-String revssh-client-windows-amd64.exe
```

```bash
# Linux（把产物与 SHA256SUMS 放在同一目录）
sha256sum -c SHA256SUMS --ignore-missing
```

`BUILDINFO` 记录了构建时间、Go 版本、git 提交、是否脏树以及每个产物的哈希，便于审计。

---

## 3. 方式 1 引导包与 `client.json`

### 3.1 引导包目录

把以下文件放在**同一个目录**一起分发（独立文件夹或 zip）：

```
revssh-client/            ← 任意目录名
├── revssh-client.exe     ← Windows；Linux 为 revssh-client（chmod +x）
├── client.json           ← 本机配置（引导 + 运行 + 自启三合一）
├── fleet.key             ← 受限注册密钥（云端管理员分发；Git 严格排除，切勿入库）
└── known_hosts           ← 云端主机公钥（应预置；未预置时首次 enroll 必须显式加 --accept-new-host-key）
```

引导包里**没有也不应该有设备私钥**：设备私钥坚持"一机一密、目标机现场生成"，由 `init`
（或首次 `enroll`）在本机自动生成。`fleet.key` 只是受限的注册钥匙，只能用来提交待审批的公钥。

`known_hosts` 应随引导包预置云端主机公钥（`client.json` 里写 `"known_hosts_path": "./known_hosts"`）。
若首次接入时该文件不存在，必须显式执行 `revssh-client enroll --accept-new-host-key` 完成首次主机密钥
记录——该开关仅允许首次连接写入新主机密钥（`StrictHostKeyChecking=accept-new`），不会关闭主机密钥校验。
`run --as-service` 与 `service install` 一律强制 `StrictHostKeyChecking=yes`，不接受
`--accept-new-host-key`，因此服务态必须先有可用的 `known_hosts`。

### 3.2 `client.json` 字段

配置文件采用严格 JSON（未知字段报错，单文件上限 64KiB）。仓库只提供占位符范例
[`docs/examples/client.example.json`](../examples/client.example.json)，真实配置永不出现在 Git 里。

| 字段 | 含义 | 备注 |
|---|---|---|
| `host` / `port` | 云端 SSH 地址 | `port` 缺省 22 |
| `user` | 登录用户 | 缺省 `tunnel-r`（线协议常量，通常不改） |
| `key_path` | 设备私钥路径 | 未配置时落在自管目录（见 §3.3） |
| `fleet_key_path` | 受限注册密钥 | 引导包内通常写 `"./fleet.key"` |
| `known_hosts_path` | 已知主机文件 | 引导包内可写 `"./known_hosts"`；须预置云端主机公钥，缺失时仅首次 `enroll --accept-new-host-key` 可完成记录 |
| `slot` / `slot_cache_path` | 手动槽位覆盖 / 槽位缓存文件 | 一般无需设置 |
| `local_target` | 本机 sshd 监听地址 | 缺省 `127.0.0.1:22`（本机 sshd 不是 22 时才改） |
| `ssh_bin` / `ssh_keygen_bin` | OpenSSH 可执行文件覆盖 | 服务态会锁定为受信任的系统路径 |
| `log_path` / `data_dir` | 日志文件 / 数据目录 | 安装为服务时固化为 `ProgramData` 等绝对路径 |
| `owner_sid` | 安装期由 `service install` 写入的属主记录 | 只读，不要手改 |

**相对路径一律相对于 `client.json` 所在目录解析**，所以引导包整体挪到任何目录都能工作。

### 3.3 发现顺序与优先级

1. `--config <path>` 显式指定；
2. 未指定时按子命令决定探测顺序：
   - `service` 子命令：**先托管配置**（Windows `C:\ProgramData\RevSSH\client.json` /
     Linux `/etc/revssh-client/client.json`），后**可执行文件同目录的 `client.json`**；
   - 其余子命令（`init` / `enroll` / `run` / `doctor`）：**先可执行文件同目录的 `client.json`**，
     后托管配置；
3. 都不存在则使用内置安全默认值。

取值优先级严格为：**显式命令行 flag > `client.json` > 内置默认值**。

设备私钥默认位置：

| 场景 | 默认路径 |
|---|---|
| 便携前台态 | `client.json` 同目录下 `keys/device_ed25519` |
| Windows 服务安装态 | `C:\ProgramData\RevSSH\keys\device_ed25519` |
| Linux 服务安装态 | `/var/lib/revssh-client/keys/device_ed25519` |

现网已有的设备私钥无需迁移：用 `--key` 或 `key_path` 指向原文件即可（见 §10）。

### 3.4 最小示例

```json
{
  "host": "cloud.example.com",
  "port": 22,
  "fleet_key_path": "./fleet.key",
  "known_hosts_path": "./known_hosts",
  "local_target": "127.0.0.1:22"
}
```

换一台全新的云端主机时，**替换 `client.json`、`fleet.key`，并同步更新 `known_hosts` 中的云端主机公钥**
（新主机密钥不同，旧 `known_hosts` 不适用；也可首次 `enroll --accept-new-host-key` 重新记录）；
换一台新设备时替换 `client.json` 与 `fleet.key` 即可。零代码改动、零重编译。

---

## 4. 接入流程（Windows 示例）

```powershell
cd C:\Tools\revssh-client            # 引导包目录

.\revssh-client.exe init                      # 生成设备私钥（幂等）
.\revssh-client.exe enroll                    # 引导包已预置 known_hosts（含云端主机公钥）
# 若未预置 known_hosts，首次改用：
# .\revssh-client.exe enroll --accept-new-host-key
# …云端管理员执行：revssh approve <别名>…

.\revssh-client.exe run                       # 启动隧道；首次运行会顺带注册开机自启（见 §6）
```

`revssh-client run` 的默认模式（D-6 / D-7）：

1. **启动前只检查一次**自启状态；进入隧道主循环后绝不再触发任何检查/注册/提权；
2. 状态明确为"未安装"时：打印即将固化的参数摘要（不含私钥内容）→ 弹出 UAC 完成注册
   → 拉起后台服务 → **有界等待（≤30s）隧道就绪实证**（服务 PID + 合法槽位 + `ssh` 连续存活 ≥5s）
   → 成功后打印状态与日志路径并退出，隧道由后台服务接管；
3. 提权被拒、非交互终端或注册失败：**打印告警并自动降级为前台运行**，隧道不会因此中断；
4. 任务已注册但就绪超时：不开第二个实例，打印日志路径并非零退出，后台任务会自行继续重试。

只想在前台跑、完全不碰系统自启：加 `--foreground`（别名 `--no-autostart`）。

---

## 5. `service` 生命周期（显式管理）

| 命令 | 作用 |
|---|---|
| `revssh-client service install [--force]` | 预检 → 复制程序副本 → 写托管配置 → 注册开机任务并启用；`--force` 覆盖已有安装（先快照旧任务与旧配置，失败时完整恢复） |
| `revssh-client service status` | 四态之一：运行中 / 已注册未运行 / 未安装 / **无权限判定** |
| `revssh-client service start` / `stop` | 启动 / 停止后台服务（停止依托 Job Object，保证子 `ssh.exe` 零残留） |
| `revssh-client service uninstall` | 停止并删除任务、程序副本与托管配置，零残留 |

### 5.1 Windows 落地内容

| 项 | 位置 / 取值 |
|---|---|
| 程序副本（任务指向它） | `C:\Program Files\RevSSH\revssh-client.exe` |
| 托管配置 | `C:\ProgramData\RevSSH\client.json`（DACL 仅 `SYSTEM` + `Administrators` 可写） |
| 密钥 / 状态 / 日志 | `C:\ProgramData\RevSSH\keys\`、`state\`、`logs\revssh-client.log`（轮转，单文件 ≤5MiB × 3） |
| 计划任务 | `\RevSSHClient`：开机触发（`BootTrigger`）、以 `NT AUTHORITY\SYSTEM` 运行、失败自动重启、无运行时限、电池供电不停止、`IgnoreNew` 单实例策略 |
| 任务命令行 | `"C:\Program Files\RevSSH\revssh-client.exe" run --as-service --config "C:\ProgramData\RevSSH\client.json"` |

安装前预检不通过（目标地址非法、私钥缺失或 ACL 不合规、`known_hosts` 缺少目标条目或可被普通用户篡改、
`ssh.exe` 不是受信任的系统路径）会**阻断且零写入**。`--as-service` 启动时会再次复核托管配置与数据目录的
DACL，发现普通用户可写或 reparse point 即拒绝启动。

### 5.2 Linux 落地内容

| 项 | 位置 / 取值 |
|---|---|
| 程序 | `/usr/local/bin/revssh-client` |
| 托管配置 | `/etc/revssh-client/client.json`（`0600 root:root`） |
| 密钥 / 状态 | `/var/lib/revssh-client/{keys,state}` |
| systemd unit | `/etc/systemd/system/revssh-client.service`：`After/Wants=network-online.target`、`Restart=always`、`RestartSec=5`、`StartLimitIntervalSec=0`、`NoNewPrivileges=yes` |
| 日志 | journald：`journalctl -u revssh-client -f` |

`uninstall` 依次执行 `systemctl disable --now` → 删除 unit 与托管配置 → `daemon-reload` → `reset-failed`，任一关键步骤失败都会非零返回而不是静默吞错。

### 5.3 升级客户端二进制

`service install` 复制的是**安装当时的程序副本**。升级 `revssh-client` 后必须重新执行
`revssh-client service install --force`，`C:\Program Files\RevSSH\revssh-client.exe` 才会刷新。
`service status` 固定输出四个字段：`installed` / `state` / `config` / `log`（不显示副本版本）。
核对安装副本请直接校验 `C:\Program Files\RevSSH\revssh-client.exe` 的 SHA256，并与发布包 `SHA256SUMS` 对照：

```powershell
Get-FileHash "C:\Program Files\RevSSH\revssh-client.exe" -Algorithm SHA256 | Format-List Hash
Get-Content .\SHA256SUMS | Select-String revssh-client-windows-amd64.exe
```

---

## 6. 无人值守开机自启是怎么防冲突的

- **防递归**：系统拉起的进程带 `--as-service`，直接进入隧道主循环，从结构上不可能再次注册；
  提权子进程被强制追加 `--no-elevate`，并自检管理员令牌双保险。
- **单实例**：按设备公钥指纹命名的跨会话文件锁（`LockFileEx` / `flock` 非阻塞 + PID/启动时间防复用）
  覆盖 `run`、`--as-service`、`--foreground` 全模式，第二个实例会立即被拒绝，首个隧道不受影响。
- **四态探测**：只有明确"未安装"才触发首次自动注册；"无权限判定"只提示不动作，不会反复弹 UAC。
- **已注册后再次执行 `run`**（D-8）：
  - 参数与托管配置**不同** → 非零退出，逐字段打印差异，并给出可直接复制的
    `revssh-client service install --force ...` 命令；绝不静默丢参，也绝不自动覆盖；
  - 参数一致且运行中 → 打印托管状态与日志路径，`exit 0`；
  - 参数一致但未运行 → 按权限策略尝试拉起服务；无权或非交互时告警提示，绝不双开。
- **旗标互斥**：`--foreground` 与 `--as-service` 同传报参数冲突（`exit 2`）。

### 验证一次真实的开机自启

```powershell
schtasks /query /tn RevSSHClient /xml        # 触发器 BootTrigger、UserId S-1-5-18、IgnoreNew
.\revssh-client.exe service status
Get-Content C:\ProgramData\RevSSH\logs\revssh-client.log -Tail 50
```

最可靠的验证是**重启并停留在锁屏界面不登录任何账号**，然后从云端执行 `revssh status`（应为 `reachable`）
或 `ssh <别名> hostname`。默认网络就绪前客户端会在进程内退避重试，无需人工干预。

---

## 7. UAC 提权与安全边界

**何时会弹 UAC**：仅在交互桌面终端中，且操作属于"首次注册"或显式的
`service install / uninstall / start / stop`。`status`、参数对比、状态未知时一律不提权。

**何时不弹**（提权闸门条件）：`stdout` 不是交互控制台（被重定向/管道/无控制台句柄）、Session 0、
`CI` 环境变量非空、传了 `--no-elevate` 或设置了 `REVSSH_NO_ELEVATE=1`。此时分两种行为：

- **首次 `run` 的自动注册**：打印告警并**自动降级为前台运行**，隧道继续（注册失败或预检失败同理）；
- **显式的 `service install / start / stop / uninstall`**：打印一条完整的"请以管理员身份运行以下命令"
  并非零退出，不会降级也不会静默继续。

**回执机制**：提权子进程是**当前进程自身镜像的绝对路径**（不经 `PATH` 查找），结果经父进程预建的
私有受限随机名回执文件（nonce 校验、≤64KiB、用完即删）回传，父进程最多等待 120 秒。

### UAC 路径核对提示（请务必养成习惯）

RevSSH 二进制未做代码签名，UAC 弹窗显示"未知发布者"属正常现象。点击"是"**之前**：

1. 展开弹窗的 **"显示更多详细信息"**，核对 **程序路径**：
   - 首次安装：应是你解压引导包的那个 `revssh-client.exe`；
   - 已安装后的维护操作：应为 `C:\Program Files\RevSSH\revssh-client.exe`。
2. 路径不符（例如来自下载目录、临时目录或可疑路径）请点"否"，先核对文件哈希再处理——
   任何程序都可以把自己命名为 `revssh-client.exe`。
3. 若你的组织策略禁用 UAC 或限制提权，请让管理员在提权终端中执行程序打印出的那条命令。

### 为什么配置要放在 `ProgramData` 且普通用户只读

计划任务以 `SYSTEM` 运行，它执行的程序、读取的托管配置、`known_hosts` 等任何文件如果落在普通用户
可写的位置，就等于给任意本地用户一条提权到 `SYSTEM` 的路径。因此 RevSSH 把任务指向
`Program Files`、数据放在仅管理员可写的 `ProgramData`，并在每次服务态启动时复核。设备私钥可以留在
你的用户目录（被替换只会导致认证失败，不构成提权）。

---

## 8. 手动配置 Windows Defender 排除项（排障指引）

RevSSH **不会、也绝不允许由程序自动修改** Windows Defender 或任何杀软的排除列表
（自动篡改安全软件属典型的规避行为，极易被误判为恶意程序）。如果遇到误报，请**由人工**按以下步骤处理：

1. **确认是误报**：打开"Windows 安全中心 → 病毒和威胁防护 → 保护历史记录"，查看被拦截/隔离的是
   `revssh-client.exe` 还是系统的 `ssh.exe`，记录其 SHA256 并与发布包的 `SHA256SUMS` 比对。
2. **优先走申诉**：带着哈希向 Microsoft Security Intelligence 提交误报，这能让后续版本不再被标记。
3. **手动添加路径排除项**（任选其一，均需管理员权限）：
   - 图形界面：Windows 安全中心 → 病毒和威胁防护 → 管理设置 → 排除项 → 添加排除 → **文件夹**，
     依次添加 `C:\Program Files\RevSSH\` 与 `C:\ProgramData\RevSSH\`；
   - 提权 PowerShell：
     ```powershell
     Add-MpPreference -ExclusionPath "C:\Program Files\RevSSH\", "C:\ProgramData\RevSSH\"
     ```
   便携前台运行时，请排除你解压引导包的目录。
4. **如果修改被拒绝**：检查"篡改防护"（Tamper Protection）是否开启、以及组织（MDM/组策略）是否禁止
   排除项；这类策略由 IT 控制，RevSSH 不会也无法绕过。
5. **恢复并复核**：从隔离区还原后执行 `revssh-client service status`；服务未运行时用
   `revssh-client service start` 或重新 `revssh-client run`。

---

## 9. Linux 速查

```bash
sudo install -m 0755 revssh-client /usr/local/bin/revssh-client
sudo install -d -m 0755 /etc/revssh-client
sudo install -m 0600 client.json /etc/revssh-client/client.json
# client.json 里 fleet_key_path 写 "./fleet.key" 即可（相对 client.json 所在目录，即 /etc/revssh-client/fleet.key）
sudo install -m 0600 fleet.key /etc/revssh-client/fleet.key
# known_hosts：预置云端主机公钥到 /etc/revssh-client/known_hosts（或首次 enroll 加 --accept-new-host-key）

# 设备私钥显式落在 §5.2 的托管路径，与 service install 使用的默认路径一致
sudo revssh-client init   --config /etc/revssh-client/client.json --key /var/lib/revssh-client/keys/device_ed25519
sudo revssh-client enroll --config /etc/revssh-client/client.json --key /var/lib/revssh-client/keys/device_ed25519
# 云端 approve 后：
sudo revssh-client service install                # 生成并启用 systemd unit
systemctl status revssh-client                    # journalctl -u revssh-client -f
```

只想离线检查 unit 语法（例如在生产宿主机上不做真实安装）：

```bash
systemd-analyze verify /etc/systemd/system/revssh-client.service
```

---

## 10. 从 v0.1.0 迁移到 v0.2.0

- v0.1.0 的**单二进制**已退役：客户端不再作为 `revssh` 的二级子命令存在，云端服务端收到旧写法会
  返回 `exit 2` 并提示改用 `revssh-client`；v0.1.0 的 Windows 单二进制产物也不再发布。
- **已审批的设备无需重新注册**：设备身份只取决于设备私钥。在 `client.json` 里把 `key_path` 指向原来的
  私钥（例如 `C:\Users\<user>\.ssh\revssh_pc_ed25519`）、`known_hosts_path` 指向原来的
  `known_hosts`，云端台账中的记录与槽位保持不变。
- 迁移步骤：
  1. 结束旧的 v0.1.0 前台进程；
  2. 放置引导包，按 §3 编写 `client.json`（引用原私钥）；
  3. `revssh-client doctor` 确认 ssh、私钥权限与云端可达；
  4. `revssh-client run` → 首次运行自动注册开机自启（或显式 `service install`）。
- **回退客户端**：`revssh-client service uninstall` 清理任务、安装副本与托管配置
  （默认自管目录下的设备私钥如需保留请先备份 `keys\`），然后重新用旧版二进制前台运行即可。

---

## 11. 故障排查

| 现象 | 常见原因 | 处理 |
|---|---|---|
| `known_hosts` 不存在 / 缺少目标主机条目 | 首次接入且引导包未预置 | 从可信渠道取得云端主机公钥写入 `known_hosts_path`；服务态不允许 `--accept-new-host-key` |
| `service install` 报私钥 ACL 不合规 | 私钥对其他用户可读 | `revssh-client init` 会收敛 DACL；或手动只保留当前用户、`SYSTEM`、`Administrators` 三条 ACE |
| 状态显示"无权限判定" | 非管理员读取不到任务定义 | 这不是"未安装"；程序不会自动重装，需要维护时在提权终端执行打印出的命令 |
| 首次 `run` 很快退出且提示就绪超时 | 后台服务未在 30s 内跑通 | 看日志 `C:\ProgramData\RevSSH\logs\revssh-client.log`；临时排障用 `--foreground` |
| 改了 `--host` 却提示参数差异并退出 | 已注册配置受保护，不自动覆盖 | 按提示执行 `revssh-client service install --force ...` |
| 第二个 `run` 立即退出 | 单实例锁 | 这是预期行为；查看 `service status` 与日志即可 |
| 云端 `revssh status` 不可达 | 隧道未建立 | `revssh-client doctor`；确认设备已 `approve`、未被吊销/拉黑 |

---

## 12. 安全清单

- 只分发 `revssh-client`，永远不要把云端 `revssh` 二进制放到设备上。
- `fleet.key`、`client.json`（含真实地址）永不入库；`check_secrets.ps1` 会在全历史范围内拦截。
- 不手改 `C:\ProgramData\RevSSH\` 下任何文件；改配置走 `service install --force`。
- 看到 UAC 弹窗先核对程序路径（§7），路径不符一律拒绝。
- 不使用任何"自动加白名单"的第三方脚本；Defender 排除项只按 §8 由人工处理。
