# RevSSH Android（v0.3.0）

独立 Android 原生客户端子工程（包名 `dev.revssh.android`，单 APK，零 Termux 依赖，不调用外部 `ssh`/`adb` 二进制）。

- **T2（已合入）**：App 壳与 View/XML 设置页、引导包严格解析与 Keystore AES-256-GCM 单信封、设备 Ed25519 密钥现场生成、GKD 四件套保活（前台服务、BootReceiver、无障碍空壳保活、电池优化白名单引导）、最近任务隐藏与告警通道、静态安全锚。
- **T3（本实现）**：基于 SSHJ `0.50.0` + 显式 Bouncy Castle `1.87` 的反向隧道核心、Shizuku `IUserService` 内 `IAdbManager` 封装、纯 Java 本地 ADB（legacy `A_AUTH` 与 `A_STLS` TLS 1.3）端口与密钥自管、使用与运维文档。

无头门禁（在 `android/` 目录执行）：

```powershell
gradlew.bat testDebugUnitTest lintDebug checkLineBudget assembleDebug --no-daemon --max-workers=2
```

仓库根目录另跑 `scripts/check_gates.ps1 -SelfTest`（含 Gate 5 Android 服务端针扫描）与 `scripts/check_secrets.ps1`。

## 代码结构（T3 落点）

| 包 | 主要职责 |
|---|---|
| `tunnel/` | `TunnelEngine`/`TunnelEngineProvider` 实现（`SshjTunnelEngine`）、显式 BC 注入与 OpenSSH 私钥加载、51B `ssh-ed25519` 常量时间 pin、`enroll`/`get-slot` 状态机、`-R` 反向转发监听器硬锁回环、切网 `NetworkCallback` 加速重连 |
| `shizuku/` | Shizuku `IUserService`（`RevsshAdbUserService`）与 Binder 通信封装、`AdbManagerGateway`（公开 `Parcel`/`transact` 调 `IAdbManager`）、700 字符 Android RSA 公钥编解码与严格校验、BSSID 校验 |
| `adb/` | `LocalAdbController` 实现（`LocalAdbControllerImpl`）、纯 JVM `LocalAdbClient`（legacy `A_AUTH` 与 `A_STLS` TLS 1.3）、`AospX509Cert` 自签证书、Keystore 加密的本地 ADB RSA-2048 密钥持久化、mDNS `NsdManager`（`resolveService`）解析 `_adb-tls-connect._tcp` |

以上代码全部为纯 Kotlin/JVM 可测分层：控制器与引擎核心不依赖 Android 框架类（框架依赖收敛在 `Provider` 与 `Shizuku`/`Binder` 薄壳），JVM 单测通过注入 fake 与本地回环 `ServerSocket`/`SSLServerSocket` 假 `adbd` 覆盖协议、状态机与全部红锚。

## 引导包（Bootstrap JSON）

App 导入单个 JSON（≤64 KiB，白名单字段，拒绝未知键与尾随数据）。字段白名单为：
`version`、`host`、`port`、`user`、`known_hosts`、`fleet_key`、`adb_port`、`cloud_adb_pubkey`。

| 字段 | 必填 | 约束与说明 |
|---|---|---|
| `version` | 否（默认 `1`） | 仅支持 `1` |
| `host` | 是 | 云端域名或 IP（仅字母数字与 `. - _ :`），`known_hosts` 主机标记必须与 `host`/`port` 对应 |
| `port` | 否（默认 `22`） | `1..65535` |
| `user` | 否（默认 `tunnel-r`） | 必须等于 `tunnel-r`（服务端受限隧道账号） |
| `known_hosts` | 是 | 单行 `<host 或 [host]:port> ssh-ed25519 <51字节 wire 的 base64>`；非标准 22 端口时主机标记必须为 `[host]:port`；**禁止任何自动接受新主机公钥** |
| `fleet_key` | 是 | OpenSSH `ssh-ed25519` 私钥全文（运行时动态解析，用于首次 `enroll`；不在源码/文档内嵌任何真实私钥） |
| `adb_port` | 否（默认 `5555`） | `1024..65535`，手机本地 `adbd` TCP 监听端口（也是云端 `revssh approve --kind adb --target-port` 应对齐的元数据端口） |
| `cloud_adb_pubkey` | 否（默认 `null`） | 云端发起 `revssh adb` 所用的 ADB **公钥**首 token（700 字符 Android RSA base64，无注释、无空白；通常取自云端 `adbkey.pub` 的第一列）。填入后隧道建立时由 App 自动预授权；填 `null` 表示不自动预授权。注意导入阶段 `BootstrapParser` 仅校验 64..4096 长度通用 base64，运行期 `authorizeCloudKey` 预授权时再用 `validateAdbPubB64Strict` 严格校验 700 字符 AOSP RSA base64（非 700 字符时 fail-closed 不执行预授权，不影响隧道上线） |

占位模板见 [`../docs/examples/android-bootstrap.example.json`](../docs/examples/android-bootstrap.example.json)。模板中尖括号占位符必须按实际环境替换后才会被 `BootstrapParser` 接受；而 `"cloud_adb_pubkey": null` 本身即可被 `BootstrapParser` 合法接受（表示不做云端 ADB 公钥自动预授权），也可替换为云端 `adbkey.pub` 的 700 字符 RSA 公钥 base64 token 以启用自动预授权。

## 首次接入与审批闭环

1. **生成设备身份与槽位查询**：设备私钥在 App 内现场生成并以 Keystore 信封加密保存在 `noBackupFilesDir`；导入引导包或重置设备身份会清空槽位缓存文件（`noBackupFilesDir/revssh/slot_cache.txt`）。
2. **启动后台服务**：`TunnelKeepAliveService` 经 `TunnelEngineProvider.create` 创建 `SshjTunnelEngine` 并交给 T2 `TunnelEngineSupervisor` 单飞执行 `runLoop()`（无需 UI 额外调用 `enroll()`）。
3. **自动 `enroll`（未审批时）**：`runLoop` 先使用**设备私钥**连云端（校验 51B 主机公钥 pin）执行无 PTY `get-slot`。若 publickey 被拒（`AuthDenied`），切换 **fleet key** 短连接发送唯一的注册命令 `enroll ssh-ed25519 <68字符设备公钥base64>`（无 PTY，绝不发送任何其他命令名）：
   - 服务端 stdout 严格解析 `PENDING SHA256:<43字符>`，且指纹必须等于本地设备公钥指纹 → 进入 `PendingApproval(fingerprint)`；
   - stderr 含 `key is blacklisted` → 进入 `Blacklisted` **终态停止一切自动重试**；
   - stderr 含 `rate limit` 或 `capacity limit`（限速/待审满额）→ 进入稳定文案 `Error` 并做 ≥65s 长退避（可被 `stop()` 打断，不被网络抖动反复唤醒刷告警）。
4. **云端审批**：管理员在云端执行：
   ```bash
   revssh pending
   revssh approve <设备指纹SHA256> --alias <别名> --kind adb --target-port <与 adb_port 一致的端口，如 5555>
   revssh ls    # 确认设备行为 kind=adb 且状态 approved
   ```
   若设备已批准或命令 `kind` 被改，也可使用 `revssh set <别名> --kind adb --target-port <端口>`。
5. **审批后自动上线**：`PendingApproval` 期间 App 以 8s→12s→18s 基数（±20% jitter）有界退避轮询 `get-slot`（最大单次间隔远小于 60s），审批后 **<60s** 自动拿到 `127.0.1.N:2222` 槽位并进入隧道 `connect` + `-R` 绑定，缓存槽位并置 `Connected(<slot>:2222)`。
6. **阿里云钥预授权（可选但推荐）**：当 `cloud_adb_pubkey` 非空时，每次成功绑定 `-R` 后节流（间隔 ≥10 分钟、单次超时 10s）调用 `LocalAdbController.authorizeCloudKey` 做 best-effort 预授权，失败不影响隧道本身（仍可后续在 Shizuku 存活时重试或手机弹窗授权一次）。

## 隧道核心硬规则（D-6 与 T0 实测结论落地）

- **显式 BC 覆盖系统裁剪**：Android 16 自带裁剪版 `"BC"` 不支持 Ed25519 完整 JCA 行为。`BouncyCastleSupport` 创建自有 `BouncyCastleProvider(1.87)` 实例，若与系统 `"BC"` 非同一实例则先移除再 `insertProviderAt(bc, 1)`，随后 `SecurityUtils.setSecurityProvider("BC")`。实测 `KeyFactory("Ed25519")` 与 `Signature("Ed25519")` 均来自该实例（`minSdk >= 26` 满足 SSHJ Ed25519 对 `java.util.Base64` 的要求）。
- **密钥格式**：fleet key 与设备私钥统一经 `OpenSSHKeyV1KeyFile`（懒加载预触发读取）解析，公钥严格导出 51B `ssh-ed25519` wire 与 68 字符无换行无填充 base64。
- **HostKey 常量时间 pin**：`PinnedEd25519HostKeyVerifier` 用 `MessageDigest.isEqual` 比对 51B wire。任何不匹配在 `connect` 阶段即失败并**显式 `client.disconnect()`**（SSHJ 在 verifier 抛异常时 TCP 可能已 connected 但未 authenticated，实例绝不复用），进入 `TunnelState.HostKeyMismatch` 且 **0 次自动重试**（含 `runLoop` 与隧道连接两处入口）。
- **KeepAlive（字节码级核验）**：默认 `DefaultConfig` 是 `KeepAliveProvider.HEARTBEAT`（只发 `SSH_MSG_IGNORE` **永不判死**）。本实现显式 `setKeepAliveProvider(KeepAliveProvider.KEEP_ALIVE)`（`KeepAliveRunner`），并在 `client.connect()` **之前**设置 `setKeepAliveInterval(5)`（单位秒）与 `setMaxAliveCount(2)`。服务端对 `keepalive@openssh.com` 回 `REQUEST_FAILURE` 属正常保活应答（`Promise.isFulfilled()` 为 true，不会误杀）；静默黑洞下客户端检出上界约 `(2+1)×5s ≈ 15s`（T0 实测 JVM ~11.7s / ART ~11.2s）。
- **在线判活唯一标准**：监控循环只看 `transport.isRunning()`，**绝不读 `isAuthenticated()` 或 `activeForwards`**（断链后后两者仍残留旧值）。一旦 `transport` 停止立即进入重连，重连前重新 `get-slot`。
- **切网加速**：在 `tunnel/` 内注册 `ConnectivityManager.NetworkCallback`（`ACCESS_NETWORK_STATE` 已在权限白名单内）维护网络 `epoch`；退避按 250ms 分片睡眠并检测 `epoch` 变化，Wi-Fi↔蜂窝切换立即打断退避重新 `get-slot`。
- **`-R` 槽位与 `bind` 重试窗口**：
  - `get-slot` stdout 去末尾 `\n`/`\r` 后拒绝一切内部/首尾空白，必须严格匹配 `127.0.1.N:2222`（`N ∈ 1..254`）。
  - `RemotePortForwarder.bind` 遇 `ConnectionException`（如旧会话半开时服务端 `ClientAliveInterval 5 × CountMax 3` 尚未释放监听，T0 实测服务端释放约 **39.4s**）不视为致命退出：绑定窗口 **65s（≥60s）**、每次 **3–5s** 退避，并在当前会话内重新 `exec get-slot` 刷新槽位。绑定成功前状态始终为 `Connecting`，**绝不假标 `Connected`**。
- **`forwarded-tcpip` 本地转发硬锁回环**：
  - 校验通道类型必须为 `forwarded-tcpip` 且其父转发 `parentForward.address:port` 等于已绑定 `<slot>:2222`；不匹配直接 `reject(ADMINISTRATIVELY_PROHIBITED)`，**0 次本地拨号**。
  - 本地目标地址由不接受任何远端参数的 `localLoopbackTarget(adbPort)` 产生，永远是字面量 `InetSocketAddress("127.0.0.1", adbPort)`（即使 `originatorIP` 是外部 IP 也绝不使用、不做 DNS 解析）。
  - 先以 **3s 超时**完成本地 `Socket.connect` **再** `ch.confirm()`；本地连接失败则 `reject(CONNECT_FAILED)`，绝不先 confirm。双向流泵采用 `StreamCopier` 守护线程 + `IOUtils.halfCloseOnCloseOutputStream` 半关闭传播 + `SocketStreamCopyMonitor`。
- **协议白名单**：`SshjTunnelConnection.execNoPty` 只允许 `get-slot` 或严格单空格 3 token 的 `enroll ssh-ed25519 <68b64>`，其余任何命令在打开会话前直接抛异常拒绝。

## Shizuku 与本地 ADB 控制（D-8 落地）

### 为什么必须经 Shizuku UserService 调 `IAdbManager`

在 Android 16 `untrusted_app` 域实测：即使反射调用 `ServiceManager.getService("adb")` 不抛隐藏 API 异常，SELinux `system_api_service` 的 `service_manager find` 权限也会对普通 App **返回 `null`**；套 `ShizukuBinderWrapper` 也无法在 App 进程内凭空获得该 Binder。因此：

- App 进程只调用**公开 Shizuku API**（`Shizuku.pingBinder`、`checkSelfPermission`、`requestPermission`、`bindUserService`/`unbindUserService`），通过 `Shizuku.bindUserService` 拉起 `RevsshAdbUserService`。
- `RevsshAdbUserService` 继承 `android.app.Service` 并覆写 `onBind`（**不在 `AndroidManifest.xml` 声明**，符合 Shizuku UserService 按 `ComponentName` 加载规则），实际运行在 Shizuku 的 **`shell` UID 进程**内。其内部 Binder `onTransact` 校验 `Binder.getCallingUid()` 必须是本进程 UID 或 `PackageManager.getPackagesForUid` 属于本包，其余调用者直接抛 `SecurityException`。
- 在 UserService（shell 域）内通过公开 `IBinder.transact` + `Parcel` 调用 `android.debug.IAdbManager`，**只使用事务码 1（`allowDebugging`）、4（`allowWirelessDebugging`）、10（`getAdbWirelessPort`）**，代码与常量层绝不声明/调用清空全部密钥的事务码 3，也不使用 `setprop` 改 `service.adb.tcp.port`。`getPairedDevices` 仅在 UserService 进程内反射取 `device.guid`（MD5 大写冒号指纹），失败降级为空列表。
- UserService 内尽力获取 Wi-Fi BSSID（反射 `IWifiManager.getConnectionInfo` 重载取 `getBSSID()`），校验 6 段 MAC 且拒绝占位 `02:00:00:00:00:00`；仅在需要拉起无线 TLS 时调用 `allowWirelessDebugging(false, bssid)`（非持久免密开关，`alwaysAllow=false`）。

### 本地 ADB 密钥与线协议（纯 Java，Shizuku 退出后仍自持）

- App 首次使用在本地生成持久化 **RSA-2048** 密钥对，经 `KeystoreCrypto`（AndroidKeyStore AES-256-GCM + AAD 绑定）加密后以原子写保存在 `noBackupFilesDir/revssh/local_adb_key.envelope`，不落明文私钥。
- 公钥编码为 AOSP 524 字节小端结构（`modulus_size_words=64`、`n0inv=-n⁻¹ mod 2³²`、`n` 256B LE、`R²=2⁴⁰⁹⁶ mod n` 256B LE、`e` u32 LE）→ **700 字符**标准 base64。
- `A_STLS` 自签客户端证书采用纯 JCA DER 编码 + `SHA256withRSA` 自签（`C=US,O=Android,CN=Adb`，serial 1，critical BasicConstraints 与 KeyUsage），不依赖 `bcpkix`。
- `A_AUTH` 签名块严格为 **15B SHA1 DigestInfo 前缀 + 20B 原始 token**（共 35B）用 `Cipher.getInstance("RSA/ECB/PKCS1Padding")` 私钥加密，与 adbd BoringSSL `RSA_sign(NID_sha1)` 一致；**绝不使用 `SHA1withRSA` 对 token 二次哈希**。
- `A_STLS` 时序：明文 `A_CNXN` → 收 `A_STLS` → 回 `A_STLS` → 原 socket 升级 TLS 1.3（出示上述客户端证书）→ 握手后**设备先发 `A_CNXN`**，客户端不再重发 `CNXN`；握手后首帧读取放在同一 `SSLException` 捕获内（未授权时服务端在握手后发 fatal alert `certificate_unknown`），异常立即关闭底层 socket。

### `enableTcp` / `disableTcp` 与 adbd 重启语义

- **永不执行 `setprop`**。开关端口通过纯 Java 本地 ADB 会话向 adbd 发送 `tcpip:<port>` 或 `usb:` 服务：
  - 优先复用已监听的本地 legacy TCP（默认/目标 `5555`）或已解析的 `A_STLS` 会话发送命令；
  - `tcpip`/`usb` 会重启整个 `adbd`，回复可能被 `CLSE` 也可能直接 EOF/RST/异常——`callServiceTolerant` 容忍这些断流，随后以 **100ms 轮询 `127.0.0.1` TCP connect 实测端口 LISTEN 状态**复核结果（`disableTcp` 成功后才写入 `manualDisabled=true`，UI 显示「已手动停用」）。
- **为什么 Shizuku 常会被杀但 App 不受影响（与自操作零误报抑制）**：`adbd` 重启会终止以 shell 身份运行的非 Root Shizuku server，但 **App 进程位于 Zygote cgroup，跨 `adbd` 重启保持原 PID 存活**。`enableTcp`/`disableTcp` 在发出 `tcpip:`/`usb:` **之前**立即开启 30s 自操作抑制窗口（`SettingsActivity` 同步在发起启停前调用 `UserStopSignals.markUserStop()`）；自操作窗口内、`manualDisabled == true` 或本地 ADB TCP 端口实测监听中时，`observeShizukuAlive()` 绝不发出虚假 `false` 告警（因此 App 自己开完端口后 Shizuku 退出不会误报）。一旦 App 本地 ADB key 已写入 `adb_keys`，后续开关端口完全不需要 Shizuku。
- **外部停掉 adbd TCP 的后台检测**：`observeShizukuAlive()` 融合 Shizuku 事件与每 15s 一次的 `127.0.0.1:<port>` 端口探活（`distinctUntilChanged`）：在非手动停用、非自操作抑制且期望开启/曾在监听时，若外部把 `adbd` TCP 停掉导致端口由通变断（即便 Shizuku binder 仍存活），或非预期 Shizuku 失联且端口未监听，则 emit `false` 交给 T2 `KeepAliveAlertMonitor` + `AlertGate` 触发 60s 防抖高优告警；端口恢复监听即 emit `true` 复位。
- **状态映射（`probeState`）**：
  - 目标端口正在监听 → `Ready(listening=true, tcpPort=port)`（即便 Shizuku 不在也如实上报「监听中」，不谎报掉权）；
  - 未监听且 `manualDisabled=true` → `Disabled`（「已手动停用」）；
  - 未监听且 Shizuku binder 存活 → `Ready(listening=false)`（未授权权限时顺带限频 `maybeRequestPermission`）；
  - 未监听且 Shizuku binder 死亡 → `ShizukuUnavailable`（「待激活 Shizuku」）。
- **mDNS `A_STLS` 端口发现**：`MdnsTlsPortResolver` 使用 `NsdManager` 发现 `_adb-tls-connect._tcp`，在 `onServiceFound` 中调用 `resolveService`（Android `onServiceFound` 回调的 `port` 默认为 0，直接读取拿不到真实端口）；`MulticastLock` 尽力获取（失败不阻断 `NsdManager`，因其 mDNS socket 由 system_server 管理）。注意无线 TLS 监听只在设备无线调试激活时存在，并非恒开；App 会回退查询 Shizuku `getAdbWirelessPort`（仅在 Wi-Fi 无线调试开启时有效）。

### 一次性初始密钥引导（必须了解的鸡生蛋边界）

App 无法直接读写 `/data/misc/adb/adb_keys`，`allowDebugging` 命中框架 `'PK'`（公钥授权请求）事件的前提是**存在一条非 TLS 的 legacy ADB 握手连接**向 adbd 投递 `A_AUTH RSAPUBLICKEY` 并收到下一个 `A_AUTH TOKEN`。

- **App 本地 key 首次进入 `adb_keys` 的两条现实路径**：
  1. **已有本地 legacy TCP 端口在监听**（例如初始用过 USB `adb tcpip`）：Shizuku 存活且已授权时，App 自动在本地 legacy 上发 `RSAPUBLICKEY` 触发 `'PK'` 并由 UserService 调用 `allowDebugging(true, appPubB64)` 完成持久化；
  2. **5555 与无线 TLS 均未开启时的纯冷启动**：纯 App 进程无法凭空打开第一条 `adbd` 通道，此时请用电脑 USB 连接执行一次：
     ```bash
     adb tcpip <adb_port>    # 默认 5555
     ```
     adbd 重启进入 TCP 监听后回到 App 点「开启本地 ADB TCP」，App 会自动经本地 legacy 完成自身公钥的 `'PK'` 授权并写入持久化 `adb_keys`（也可先用 `adb tcpip 5555` 再由 App 切到任意目标端口）。此后 App 永久自持，无需电脑。
- **预授权云端 ADB 公钥（`authorizeCloudKey`）**：
  - 严格尊重用户手动停用：`manualDisabled == true` 时直接 fail-closed 返回失败（绝不调用 `doEnableTcp` 或暗发 `tcpip:` 重开用户关掉的端口）；自动预授权只使用已处于监听状态的本地 legacy 端口（不会自动开启新端口）。
  - 要求 Shizuku binder 存活且已授予权限（无权限时触发一次 `requestPermission` 并返回失败说明）；输入公钥先经 `validateAdbPubB64Strict` 严格校验（必须 canonical 524B/700 字符 base64、无注释无内部空白），**畸形输入 0 网络/0 Binder 副作用直接拒绝**。
  - **不需要云端私钥**：App 在 `127.0.0.1` legacy 非 TLS 端口上先发一个**故意无效的 dummy 签名**（防止 App 自身 key 已在 `adb_keys` 导致签名直接通过而不触发目标公钥的 `'PK'`），被拒后发送 `A_AUTH RSAPUBLICKEY`（载荷为 `$cloudPubB64 revssh-android\0`）触发框架针对**云端公钥指纹**的 `'PK'` 事件；同时循环调用 UserService `allowDebugging(true, cloudPubB64)` 并以 200ms 短超时读取帧。一旦收到 `A_CNXN` 即证明 adbd 授权 handler 命中并执行了 `alwaysAllow=true` 持久化分支（写 `adb_keys`）。测试 socket 随即关闭，不影响任何其它 ADB 会话。
  - **非侵入状态探测绝不弹窗**：普通 `openLegacy(..., allowOwnKeyOffer=false)` 只发一次自身签名，被拒立即关闭，**绝不发送 `RSAPUBLICKEY`**，因此 `probeState`/`enableTcp` 探测不会弹出系统「允许 USB 调试」对话框。
- **纯蜂窝 / 无 Wi-Fi 边界说明**：
  - 已处于 `tcpip` 监听模式的 `adbd` 绑定所有接口，App 通过 `127.0.0.1` loopback 访问**不依赖 Wi-Fi**，纯蜂窝下开关本地端口依然可用（`127.0.0.1` 不经过运营商网络）。
  - 但 mDNS 无线调试发现与 Wi-Fi BSSID 绑定的 `allowWirelessDebugging` 依赖 Wi-Fi；纯蜂窝下若本地 legacy TCP 已关闭且 App key 尚未写入 `adb_keys`，无 Wi-Fi/无 Shizuku 时将无法自动重开，需要 USB `adb tcpip <adb_port>` 引导一次（或在有 Wi-Fi 处重新拉起 Shizuku）。

### Shizuku 激活与权限

1. 手机安装官方 Shizuku（`moe.shizuku.privileged.api`）。非 Root 设备按 Shizuku 官方指引用电脑 USB 激活：
   `adb shell sh /sdcard/Android/data/moe.shizuku.privileged.api/start.sh`（每次手机重启或 `adbd` 非 Root 重启后若仍需 Shizuku 则需重新激活）。
2. 打开 Shizuku「已授权应用」勾选 **RevSSH**（声明权限 `moe.shizuku.manager.permission.API_V23`）。App 探测到 binder 存活但未授权时也会限频（60s）主动发起授权请求。
3. 已按上文完成 App 本地 ADB key 持久化后，日常 `revssh adb` 使用不再依赖 Shizuku 常驻。

## 云端 `revssh adb` 联调（对接 T1）

链路：云端 `revssh adb <alias> ...` → 云端 loopback `<slot>:2222`（即手机 `-R <slot>:2222:127.0.0.1:<adb_port>` 的远端监听）→ SSH 加密隧道 → 手机 `127.0.0.1:<adb_port>` 上的 `adbd`。

- 云端 `adb` 客户端自身也需要被手机授权（它作为连接发起方走 `A_AUTH`）：推荐在引导包填入 `cloud_adb_pubkey`（云端 `adbkey.pub` 首 token）让 App 预授权，或在手机弹窗点「始终允许」一次；确认 `/data/misc/adb/adb_keys` 已包含该云端公钥后，隧道断开重连或 `adbd` 重启都不影响 `adb` 免弹窗连接。
- 云端执行前确保手机 `-R` 已 `Connected`，且 `revssh ls` / `revssh status` 显示该设备 `kind=adb` 且 TCP 可达。
- 常用命令（云端执行）：
  ```bash
  revssh adb <别名> --timeout 20s -- shell getprop ro.product.model
  revssh adb <别名> shell getprop ro.build.version.release
  revssh adb <别名> --disconnect
  ```
  注意（T1 安全策略已内建）：
  - `<别名>` 必须是 `kind=adb` 的已审批设备；固定连接 `<slot>:2222`，不接受 `-s` 等以 `-` 开头的全局 adb 参数（参数以 `-` 开头时请放在 `--` 之后作为子命令参数）；
  - 为防止破坏共享的云端 `adb server`（5037）或其它设备会话，`kill-server`、`start-server`、`connect`、`disconnect`、`reconnect`、`nodaemon`、`mdns`、`pair`、`unpair` 子命令被禁止，需要断开云端客户端连接请用 `revssh adb <别名> --disconnect`；
  - `adb` 客户端二进制解析顺序：`--adb-bin` > 配置 `ADBBin` > `/opt/revssh-platform-tools/adb` > `PATH` 中的 `adb`，找不到时 fail-closed 报错，`revssh` 绝不自动安装软件包。
  - `revssh status` 对 `kind=adb` 只做 TCP 探测，不走 SSH shell 探测。

## 安全与测试红线

- **源码与文档零私钥**：仓库任何 `.kt`/`.xml`/文档都不含完整私钥头字面量；单测密钥全部运行时 `KeyPairGenerator`/`OpenSshEd25519.generateIdentity()` 动态生成。
- **`.kt`/`.xml` 行数预算**：`src/main` 与 `src/test` 全部文件 ≤800 行（`checkLineBudget` 门禁强制）。
- **Manifest / 构建脚本契约不变**：T3 不改动 `AndroidManifest.xml` 与 `build.gradle.kts`，保持 T2 锁死的 8 项权限白名单与依赖版本。
- **JVM 单测**：`testDebugUnitTest` 保留 T2 全部 113 个测试断言不变，新增 T3 测试覆盖：
  - 显式 BC 实例一致性、`OpenSSHKeyV1KeyFile` 正反/截断解析、68B wire/base64 严格规范、51B 常量时间 pin 正反红锚；
  - `KeepAliveRunner`（`interval=5`、`maxAliveCount=2`）`connect` 前配置断言、非白名单 exec 在网络前拒绝；
  - `forwarded-tcpip` 恶意目的地址/非匹配槽位仍只拨 `127.0.0.1`、先 connect 后 confirm、本地拒连不 confirm；
  - `enroll`/`get-slot`/`key is blacklisted`（0 重试）/限速长退避/`PendingApproval` <60s 自动上线/bind 冲突 65s 窗口不假 `Connected`/`transport` 掉线重连/切网 epoch 立即唤醒状态机；
  - 524B Android RSA 公钥字段数学核验、`A_AUTH` DigestInfo+raw token 非二次哈希验签、真 loopback socket legacy 握手与 `callService`、非侵入探测绝不发 `RSAPUBLICKEY`、PK-prompt dummy 签名→云端公钥→`A_CNXN` 流程、JVM TLS 1.3 `A_STLS` 升级与拒绝客户端证书 fail-closed；
  - `LocalAdbController` 端口范围 fail-closed、幂等不重开 adbd、容忍 EOF/`SocketException` 复核端口 LISTEN、`usb:` 后 `manualDisabled`（`Disabled`）、云端公钥畸形 0 副作用拒绝；
  - 静态红锚及内存变异自证（禁 `isAuthenticated` 判活、禁 PTY、禁 `PromiscuousVerifier`、禁 `setprop`、禁清空密钥事务码 3、禁 `SHA1withRSA` 等）。
