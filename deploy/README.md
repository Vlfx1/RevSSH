# RevSSH deploy/ 脚本与探针套件

本目录冻结自 `spec v2` §3.0 / §T3，并按 `spec v1.1` §三 T2 完成 v0.2.0 升级加固（产物身份校验、
旧二进制备份、原子替换、失败回滚、低权 gate 冒烟）。所有文件必须是 **LF 换行**；`tunnel-r.conf` 与
`*.sh` 均按 Linux 云端 OpenSSH 9.2p1 编写。部署属于受控变更：先 `--dry-run`，再由主裁授权执行。

## 1. 文件清单

| 文件 | 用途 |
|---|---|
| `tunnel-r.conf` | `/etc/ssh/sshd_config.d/tunnel-r.conf` 模板（`Match User tunnel-r` + 末行 `Match all`） |
| `install.sh` | 幂等部署：产物身份校验 → 备份（含旧二进制）→ 账号/目录/二进制原子替换/软链 → 落 `tunnel-r.conf` → `sshd -t` + `sshd -T` 校验 → `systemctl reload ssh` → 一次性 `/root/.ssh/config` Include |
| `rollback.sh` | 移除 `tunnel-r.conf` → `sshd -t` → `systemctl reload ssh` → 复核 22 端口与 `tunnel@` |
| `deploy_smoke.sh` | 部署后只读验收：`V-7-1` 全项 + `V-7-3` 隔离语法错误拒绝 reload 红锚 + `V-5-2` 二进制身份与低权 gate 冒烟 |
| `security_probes.sh` | 负向安全探针：`V-1-2`、`V-2-1`、`V-2-2`、`V-3-2`、`V-3-3`（含正向对照） |

## 2. 部署（T4 受控执行）

### 2.1 前置事实

- 云端 `OpenSSH_9.2p1`，`/etc/ssh/sshd_config` 已 Include `/etc/ssh/sshd_config.d/*.conf`。
- 运行用户 `root`；`systemd` 服务名为 `ssh`。
- 持久化数据与文件权限按 `spec v2` §3.0.2：
  - `/etc/revssh` `root:revssh-read 0750`，`config.json` `root:revssh-read 0640`
  - `/var/lib/revssh` `root:revssh-read 0750`，`registry.json` `root:revssh-read 0640`、
    `registry.json.bak` `root:root 0600`、`registry.lock` `root:root 0600`、
    `blacklist_fps.txt` `root:tunnel-r 0640`
  - `/var/spool/revssh/pending` `tunnel-r:root 0700`
- `tunnel-r`：home `/var/empty`（不可写）、shell `/usr/local/libexec/revssh-shell`、密码锁定。
- `revssh-auth`：home `/var/empty`、shell `/usr/sbin/nologin`、密码锁定、属 `revssh-read`。

### 2.2 install.sh

```bash
# 只读预检：不写生产配置/账号/数据（含产物身份校验）
sudo bash deploy/install.sh --dry-run

# 正式部署 / 升级（--binary 指向 build.ps1 产出的服务端产物 revssh-linux-amd64）
sudo bash deploy/install.sh --binary /path/to/revssh-linux-amd64

# 负向红锚：客户端产物必须被拒收，且生产零改动
sudo bash deploy/install.sh --binary /path/to/revssh-client-linux-amd64   # 预期：ERROR ... refusing to install
# 负向红锚：目标架构不符（例如把 revssh-linux-arm64 装到 x86_64 宿主）同样拒收
sudo bash deploy/install.sh --binary /path/to/revssh-linux-arm64          # 预期：ERROR ... architecture check failed
```

- **产物身份校验（安装前、含 `--dry-run`）**：有 `go` 时用 `go version -m` 断言 buildinfo `path`
  行**精确等于** `revssh/cmd/revssh`（TAB 定界，`revssh/cmd/revssh-client` 永不匹配）；无 `go` 时回退到
  二进制内嵌的明文标记：含 `revssh/internal/server`、不含 `revssh/cmd/revssh-client`、含
  `path<TAB>revssh/cmd/revssh`。任一不满足即拒收——把 `revssh-client-linux-amd64` 误装成服务端会让
  `revssh-shell` / `akc` 全部失效、所有设备断线且无法重连，这道校验在动任何东西之前就拦下它。
- **架构校验**：有 `go` 时同时断言 `go version -m` 的 `build\tGOOS=linux` 与
  `build\tGOARCH=<宿主 GOARCH>`；无 `go` 时读取 ELF 头（magic `7f454c46` + `e_machine` 偏移 18：
  `x86_64=0x3e00`、`aarch64=0xb700`）与 `uname -m` 比对。任一不符即拒收（如把 arm64 产物装到 x86_64 宿主）。
- **可选完整性**：二进制同目录若有 `SHA256SUMS`（`build.ps1` 产出），对应条目必须匹配，否则拒收。
- **`--binary` 语义**：显式传入时**必定替换**已有的 `/usr/local/bin/revssh`；未传且已有二进制时保留并
  打印明确提示（升级请显式传 `--binary`）。
- **旧二进制备份**：替换前 `cp -a` 到 `$BACKUP_DIR/revssh.bin.before` 并记录
  `revssh.bin.before.sha256`；完成后记录 `revssh.bin.after.sha256`。
- **原子替换**：先 `install` 到同目录临时文件 `/usr/local/bin/.revssh.new.$$`，校验 sha256 一致后
  `mv -f` 覆盖——读取方永远看不到半截二进制，正在运行的实例继续使用旧 inode。
- **失败回滚闭环**：一切变更开始后即布防 `ERR` trap + `die` 自动回滚——`registry.lock` inode 异常、
  二进制替换后到 `tunnel-r.conf` 部署之间的任意失败、`sshd -t` 失败、`sshd -T -C user=tunnel` 与部署前
  diff 非空、主配置 sha256 变化、`sshd -T -C user=tunnel-r` 缺少关键指令、`systemctl reload ssh` 失败，
  以及 reload 后 `systemctl is-active ssh` 失败，都会恢复旧 `tunnel-r.conf` **和旧二进制**（全新安装则
  移除新二进制与软链）再退出非零；reload 之前的失败绝不 reload。`systemctl reload ssh` 成功且 `ssh`
  active 之后才解除回滚布防。
- **原子恢复并保留原权限**：恢复配置走 `/etc/ssh/sshd_config.d/.tunnel-r.conf.restore.$$` + `mv -f`，
  恢复二进制走 `/usr/local/bin/.revssh.restore.$$` + `mv -f`，两者都用 `cp -a` 从备份复制，原属主/权限
  原样保留。
- **`registry.lock` inode 保护**：已存在的 `/var/lib/revssh/registry.lock` 只校正属主/权限，绝不重建；
  安装前后 inode 记入 `registry.lock.inode.before/after`，发生变化即触发上述回滚并报错。
- 幂等；每次运行在 `/var/backups/revssh/install-<UTC时间戳>/` 留存：
  `sshd_config`、`sshd_config.d/`、`root.ssh.config`（如存在）、
  `tunnel-r.conf`（如存在）、`sshd-T-user-tunnel.before`、`sshd_config.sha256.before`、
  `ssh-mainpid.before`、`ufw-status.before`、`docker-containers.before`、
  `revssh.bin.before`(+`.sha256`，替换了二进制时)、`registry.lock.inode.before`；成功后再写
  `sshd-T-user-tunnel.after`、`sshd-T-user-tunnel.diff`（应为空）、
  `sshd-T-user-tunnel-r.after`、`ssh-mainpid.after`、`ufw-status.after`、
  `docker-containers.after`、`revssh.bin.after.sha256`、`registry.lock.inode.after`。
- 全部通过后才执行 `systemctl reload ssh`（**绝不 restart**），并核对服务 active。
- `/root/.ssh/config`：默认幂等检查/在顶部前置一行
  `Include ~/.ssh/config.d/revssh.conf`（原文件正文逐字节保留并先备份）；
  `--skip-ssh-include` 可跳过并提示手工处理。
- 仅创建缺失的 `config.json`（`{"fleet_pubkeys":[]}`）与 `registry.json`
  （`{"version":1,"devices":[]}`）；已有内容不覆盖。`fleet_pubkeys` 需由运维/`revssh`
  后续填入。
- `--validate-config-only <file>` 只执行 `sshd -t -f <file>`，供 `deploy_smoke.sh`
  在 `/tmp` 做隔离语法错误红锚，不触碰生产配置，也不调用 `systemctl`。

### 2.3 部署后

```bash
sudo bash deploy/deploy_smoke.sh --backup-dir /var/backups/revssh/install-<timestamp>
```

- 若省略 `--backup-dir`，自动取 `/var/backups/revssh/install-*` 最新目录。
- `--webui-health-url` 默认 `http://127.0.0.1:8619/api/health`（可用
  `REVSSH_WEBUI_HEALTH_URL` 覆盖）。
- `--wake-lease-file` 默认遍历所有匹配 `*-wake-lease.json` 的候选文件
  （`/root/.mqtt-agent/`、`/data/mqtt-agent/`、`/data/webui-data/`），任一有效
  （32hex `lease_id` + `pid` 存活）即通过并打印所用文件；也可用
  `REVSSH_WAKE_LEASE_FILE` 指定单个文件。
- 退出码：0 全绿；1 有失败项；2 参数/前置错误。

### 2.4 deploy_smoke.sh 项次索引（V-7-1 / V-7-3）

| 项次 | 验收 ID | 检查内容 |
|---|---|---|
| 1 | V-7-1 | 部署备份目录存在且含 `sshd_config` + `sshd-T-user-tunnel.before` |
| 2 | V-7-1 | `sshd -t` 退出码 0 |
| 3 | V-7-1 | `/etc/ssh/sshd_config` sha256 与备份副本一致（主配置未改） |
| 4 | V-7-1 | `sshd -T -C user=tunnel`：安装前/后 diff 为空，且当前输出与安装前基线一致 |
| 5 | V-7-1 | `systemctl reload ssh` 后 MainPID 不变（before=after=now）且 `ssh` active |
| 6 | V-7-1 | 22 端口仍在监听 |
| 7 | V-7-1 | mosquitto 1883、9001 在 `127.0.0.1` 监听 |
| 8 | V-7-1 | WebUI `/api/health` HTTP 200 且含 `ok`、`version` 字段 |
| 9 | V-7-1 | `wake_lease`：`lease_id` 为 32hex、`pid` 存活 |
| 10 | V-7-1 | `ufw status` 为 active，且与部署前快照一致（有快照时） |
| 11 | V-7-1 | `docker ps` 运行容器集合非空，且与部署前快照一致（有快照时） |
| 12 | V-7-1 | `ss -ltnH '( sport = :2222 )'` 监听地址只能是 `127.0.1.1..254:2222`（无监听亦通过） |
| 13 | V-7-1 | `sshd -T` 全局 `tcpkeepalive yes` |
| 14 | V-7-1 | 已落位 `tunnel-r.conf` 与仓库模板一致；`sshd -T -C user=tunnel-r` 关键指令齐全 |
| 15 | V-7-3 | `install.sh` / `rollback.sh` `bash -n` 通过 |
| 16 | V-7-3 | 隔离 `/tmp` 配置：合法模板通过 `sshd -t` 基线；注入非法指令后 `install.sh --validate-config-only` 非零退出 |
| 17 | V-7-3 | 上述负向路径未调用 `systemctl`（stub 标记断言），生产 ssh MainPID 未变 |
| 18 | V-5-2 | 已安装 `/usr/local/bin/revssh` 是**服务端**构建（`go version -m` 的 buildinfo `path` 精确为 `revssh/cmd/revssh`；无 `go` 时用字节标记：含 `revssh/internal/server`、不含 `revssh/cmd/revssh-client`），且 `/usr/local/libexec/revssh-shell` 指向它 |
| 19 | V-5-2 | 升级前备份的旧二进制 `revssh.bin.before` 与其 `sha256` 一致（无备份时以 PASS 注明"无可验证项"） |
| 20 | V-5-2 | `runuser -u revssh-auth -- revssh akc tunnel-r <随机指纹> ssh-ed25519 <随机公钥>`（现场 `ssh-keygen` 生成的一次性密钥，用后 `shred`）：须 `exit 0` 且输出为空 |
| 21 | V-5-2 | 对 `revssh ls --json` 列出的每个在册设备，以 `revssh-auth` 身份调用 `akc`，输出必须**逐字等于** `restrict,port-forwarding,permitlisten="<slot>:2222",command="revssh-gate get-slot <slot>:2222" ssh-ed25519 <pubkey>`（项次 20 的正向对照；无在册设备时以 PASS 注明） |
| 22 | V-5-2 | `runuser -u tunnel-r -- env SSH_ORIGINAL_COMMAND=id revssh-shell -c id` 须非零、stdout 空且 stderr 含 `revssh-shell: command denied`；正例 `SSH_ORIGINAL_COMMAND=get-slot revssh-shell -c "revssh-gate get-slot 127.0.1.1:2222"` 输出 `127.0.1.1:2222`、`exit 0` |
| 23 | V-5-2 | 向 `/usr/local/bin/revssh` 传已退役的旧版二级子命令名 `client` 须返回 `exit 2` 且 stderr 含 `revssh-client` 迁移提示（旧写法已退役） |
| 24 | V-5-2 | `registry.lock` 当前 inode 与安装快照 `registry.lock.inode.before` 一致（锁从未被重建） |

> 0 skip：任一项失败即非零退出并列出失败项。`deploy_smoke.sh` 除隔离 `/tmp` 校验与项次 20 的一次性
> 探针私钥（仅存在于脚本私有临时目录，用后销毁）外**完全只读**；项次 19/21 在"无旧二进制备份 / 无在册
> 设备"时以 PASS 明示"无可验证项"，不会静默跳过失败。项次 18~24 全部不触碰在册设备与台账。

### 2.5 v0.1.0 → v0.2.0 受控升级与二进制回退

```bash
# 0) 快照（由云端席执行）：权限属主、registry.lock inode、现网二进制 sha256
stat -c '%n|%U:%G|%a|%i' /etc/revssh /var/lib/revssh /var/lib/revssh/registry.lock /var/spool/revssh
sha256sum /usr/local/bin/revssh

# 1) 负向红锚：客户端产物必须被拒收，且生产零改动
sudo bash deploy/install.sh --binary /path/to/revssh-client-linux-amd64      # 预期非零 + refusing to install

# 2) 只读预检（含产物身份校验），再正式原子升级
sudo bash deploy/install.sh --dry-run --binary /path/to/revssh-linux-amd64
sudo bash deploy/install.sh        --binary /path/to/revssh-linux-amd64

# 3) 核对与验收
sha256sum /usr/local/bin/revssh        # 必须等于本地 dist/revssh-linux-amd64（或 SHA256SUMS 条目）
sudo bash deploy/deploy_smoke.sh       # 24 项全绿（含 18~24）
revssh doctor                          # ok=true
```

- 升级**不中断既有隧道**：已建立的 `sshd: tunnel-r@notty` 会话保持，`reload` 不 `restart`；
  v0.1.0 客户端对新服务端的 `enroll` / `get-slot` / 隧道线协议保持兼容。
- **二进制回退**（升级后服务端异常时，不需要重跑 `install.sh`）：
  ```bash
  B=/var/backups/revssh/install-<UTC时间戳>
  # 1) 核对备份完整性（.sha256 文件只存哈希）
  [ "$(sha256sum "$B/revssh.bin.before" | awk '{print $1}')" = "$(cat "$B/revssh.bin.before.sha256")" ] \
    || { echo "backup checksum mismatch, refusing to roll back"; exit 1; }
  # 2) 同目录临时文件 + 原子替换，与 install.sh 的替换方式一致（cp -a 保留原属主/权限）
  cp -a "$B/revssh.bin.before" /usr/local/bin/.revssh.rollback.$$
  mv -f /usr/local/bin/.revssh.rollback.$$ /usr/local/bin/revssh
  # 3) 复验
  sudo bash deploy/deploy_smoke.sh
  ```
  `tunnel-r.conf`、台账与 `registry.lock` 均无需改动；回退后同样跑一遍 `deploy_smoke.sh`
  （项次 18 会确认回退后的二进制仍是服务端构建）。

## 3. 回滚（rollback.sh）

```bash
sudo bash deploy/rollback.sh --dry-run     # 只读预检
sudo bash deploy/rollback.sh               # 执行回滚
```

- 动作：备份并删除 `/etc/ssh/sshd_config.d/tunnel-r.conf` → `sshd -t`（失败则恢复旧文件、
  不 reload）→ `systemctl reload ssh`（绝不 restart）→ 复核：
  - 22 端口监听；`/etc/ssh/sshd_config` sha256 前后不变；
  - `sshd -T -C user=tunnel` 前后 diff 为空；
  - 回滚前已存在的 `sshd: tunnel@` 会话 PID 在 reload 后仍存活；
  - broker `127.0.0.1:1883` 仍在监听。
- 可选 `REVSSH_TUNNEL_PROBE_CMD="<命令>"`：额外执行一次真实的 `tunnel@` 连通性探针，
  要求退出 0；若未设置且回滚前无活跃 `tunnel@` 会话，脚本会给出 WARN 并仅以配置基线 +
  broker 监听作证。
- 回滚**不删除** `tunnel-r` / `revssh-auth` 账号、数据目录与 `/root/.ssh/config` 的
  `Include` 行（保持幂等可再次部署）；需要清场时由 T4 另行人工处理。

## 4. 安全探针（security_probes.sh）

在云端宿主机以 **root** 运行（需要 `ss`、`ssh`、`sftp`、`sshd`、`python3`、`revssh`）。
脚本禁止关闭严格主机密钥校验（`StrictHostKeyChecking` 固定取 `yes`）：`tunnel-r`
探针使用 `--known-hosts`，`--alias-a/--alias-b` 别名检查默认使用 ssh 默认 known_hosts，
也可用 `--device-known-hosts PATH` 指定设备 known_hosts。所有负向探针均先通过 `ssh -v`
核验 `Authenticated to` 后，再断言服务端/协议明确拒绝语义；`timeout` 的 rc=124 一律判
FAIL。

```bash
sudo bash deploy/security_probes.sh \
  --server-host <云端SSH主机名或IP> \
  --known-hosts /root/.ssh/known_hosts \
  --approved-key-a /path/to/device_a_ed25519 \
  --slot-a 127.0.1.11 --alias-a probe-a \
  --approved-key-b /path/to/device_b_ed25519 \
  --slot-b 127.0.1.12 --alias-b probe-b \
  --enrollment-key /path/to/fleet_enrollment_key \
  --revssh-bin /usr/local/bin/revssh \
  --pending-dir /var/spool/revssh/pending
```

前置与副作用（务必阅读）：

- 设备 A/B 已 `approve`；`V-3-3` 需要 A、B **同时在线**且 `/root/.ssh/config` 已启用
  `Include ~/.ssh/config.d/revssh.conf`（`ssh $ALIAS_B true` 可用）。
- `V-3-3` 会对 **A 执行 `revssh revoke`**（真实吊销 A 并踢在线旧隧道），执行后 A 需要重新
  走审批；请使用 T4 验收专用设备或可重建的测试 key。B 全程不被吊销。
- `V-3-2` 正向对照会真实登记一个新指纹到 pending（输出 `PENDING SHA256:...`），脚本保留
  该条目供运维 `revssh reject` 清理，不自动删除。
- `V-2-1`/`V-2-2` 正向对照要求槽位 A 可绑定：若设备 A 的真实隧道已占用槽位 A，正向
  对照直接以既有 `127.0.1.A:2222` 监听作为通过证据；否则脚本用 A key 临时拉起隧道验证
  后停止。`V-2-2` 的“他机槽位”使用 B 槽位，故 A/B 槽位必须不同。
- 探针运行时不得有同机其它进程占用本地测试端口 `18830`（`-L`）与 `10800`（`-D`）。

项次与验收映射：

| 验收 ID | 脚本检查 |
|---|---|
| V-1-2 | 现存 2222 监听必须全部是 `127.0.1.1..254:2222`；若当前无监听，则用 A key 临时拉起隧道验证只出现在自身槽位、停止后监听消失 |
| V-2-1 | 前置：`--approved-key-a` 经 `get-slot` 实测认证通过且返回自身槽位；正向：A key 建隧道成功（或既有 A 槽位监听）；负向：交互 shell 无 shell 输出、shell 命令与任意命令 `id` 显式 `revssh-shell: command denied`、`-tt` PTY `PTY allocation request failed`、`-X` 拒绝、`-A` 不暴露且配置 `allowagentforwarding no`、`-L 127.0.0.1:18830->127.0.0.1:1883` 被服务端拒、`-D 10800` SOCKS 连接失败、`-W 127.0.0.1:1883` 失败、`sftp` 失败、`PreferredAuthentications=none` 认证列表不含 password、以及 `sshd -T -C user=tunnel-r` 有效配置基线 |
| V-2-2 | 前置：A key `get-slot` 认证绑定通过；正向：自身槽位 `127.0.1.A:2222` 可绑定；负向：`0.0.0.0:2222`、`[::1]:2222`、`127.0.0.1:2222`、`127.0.1.250:2222`、他机槽位 `127.0.1.B:2222`、异端口 `127.0.1.A:2223` 全部非零退出且不产生新监听，且均带 `Authenticated to` 与服务端明确拒绝语义 |
| V-3-2 | 20 次未授权随机 ED25519 公钥连接全部失败，`pending` 条数与目录内容哈希不变；随后有效 enrollment key 登记新公钥返回 `PENDING SHA256:...`，`pending` 恰 +1 且落盘 `<sha256_hex>.json` |
| V-3-3 | 前置：A key `get-slot` 认证绑定通过；A/B 在线且别名严格 rc=0；从调用 `revssh revoke A` 之前开始计时（revoke 带 timeout 且 rc 必须为 0），A 旧监听从 revoke 起 ≤5s 消失、A 别名与 key 重连均带明确拒绝/关闭/认证语义且 rc 非 0/非 124，B 监听与 `ssh B` 严格 rc=0 |

退出码：0 全绿；1 有失败项；2 参数/前置错误。

## 5. 云端只读复核（astrbot-cloud 负责）

T3 互审时由 `astrbot-cloud` 在云端 9.2p1 上做只读/隔离校验（不得改动生产配置）：

```bash
# 隔离 /tmp 目录校验模板语法（不触生产配置）
tmp="$(mktemp -d)"
mkdir -p "$tmp/sshd_config.d"
cp deploy/tunnel-r.conf "$tmp/sshd_config.d/tunnel-r.conf"
{
  printf 'Include %s/sshd_config.d/*.conf\n' "$tmp"
  for k in /etc/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_ecdsa_key /etc/ssh/ssh_host_rsa_key; do
    [ -f "$k" ] && printf 'HostKey %s\n' "$k"
  done
  printf 'PidFile %s/sshd.pid\n' "$tmp"
} > "$tmp/sshd_config"
sshd -t -f "$tmp/sshd_config"
sshd -T -f "$tmp/sshd_config" -C user=tunnel-r | grep -Ei \
  'authorizedkeys|allowtcpforwarding|permitopen|gatewayports|permittty|x11forwarding|allowagentforwarding|clientalive'
rm -rf "$tmp"
```

同时由 `zcode-task` 互审探针可执行性（参数切片、防假绿、正向对照）；T4 再执行真实部署
与端到端验收。
