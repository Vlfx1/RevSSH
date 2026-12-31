#!/usr/bin/env bash
# RevSSH T3 security probe suite (run on the cloud host as root).
# Encodes V-1-2, V-2-1, V-2-2, V-3-2, V-3-3 with positive controls and
# fail-closed assertions. Never disables strict host key checking.
set -uo pipefail

TUNNEL_USER="tunnel-r"
SERVER_HOST="${REVSSH_PROBE_HOST:-}"
SERVER_PORT=22
KNOWN_HOSTS="/root/.ssh/known_hosts"
DEVICE_KNOWN_HOSTS=""
KEY_A=""
SLOT_A=""
ALIAS_A=""
KEY_B=""
SLOT_B=""
ALIAS_B=""
ENROLLMENT_KEY=""
REVSSH_BIN="/usr/local/bin/revssh"
PENDING_DIR="/var/spool/revssh/pending"
CLIENT_SSH_CONFIG=""

PASS=0
FAIL=0
FAILED_NAMES=()
BG_PIDS=()
PROBE_TMP=""
SPAWNED_PID=""
PROBE_ERR=""

log()  { printf '[security-probes] %s\n' "$*"; }
die()  { printf '[security-probes][ERROR] %s\n' "$*" >&2; exit 2; }

pass() {
    PASS=$((PASS + 1))
    printf '  [PASS] %s\n' "$*"
}
fail() {
    FAIL=$((FAIL + 1))
    FAILED_NAMES+=("$*")
    printf '  [FAIL] %s\n' "$*"
}
record() {
    local ok="$1"; shift
    if [[ "$ok" == 1 ]]; then pass "$*"; else fail "$*"; fi
}

cleanup() {
    local pid
    for pid in "${BG_PIDS[@]:-}"; do
        if [[ -n "$pid" ]]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    if [[ -n "$PROBE_TMP" ]]; then rm -rf -- "$PROBE_TMP"; fi
    return 0
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage: security_probes.sh --server-host HOST \
  --approved-key-a KEY --slot-a 127.0.1.A --alias-a A \
  --approved-key-b KEY --slot-b 127.0.1.B --alias-b B \
  --enrollment-key KEY [options]

Options:
  --server-host HOST        Server SSH host used for tunnel-r probes
  --server-port PORT        SSH port (default 22)
  --known-hosts PATH        known_hosts with server host key (default /root/.ssh/known_hosts)
  --device-known-hosts PATH known_hosts for --alias-a/--alias-b checks
                            (default: ssh default known_hosts; StrictHostKeyChecking=yes)
  --approved-key-a PATH     Private key of approved device A
  --slot-a ADDR             Slot of A (127.0.1.1..254)
  --alias-a ALIAS           SSH alias of A (used by V-3-3)
  --approved-key-b PATH     Private key of approved device B
  --slot-b ADDR             Slot of B (127.0.1.1..254, distinct from A)
  --alias-b ALIAS           SSH alias of B (used by V-3-3)
  --enrollment-key PATH     Valid enrollment private key (V-3-2 positive control)
  --revssh-bin PATH         revssh CLI (default /usr/local/bin/revssh)
  --pending-dir PATH        pending spool dir (default /var/spool/revssh/pending)
  --client-ssh-config P     ssh config for alias checks (default ssh default)
  --help

Prerequisites: run on cloud host as root; devices A and B are approved/online
for V-3-3, and slots A/B are distinct. V-3-3 revokes device A at the end.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --server-host)
            [[ $# -ge 2 ]] || die "--server-host requires a value"
            SERVER_HOST="$2"; shift 2 ;;
        --server-host=*) SERVER_HOST="${1#*=}"; shift ;;
        --server-port)
            [[ $# -ge 2 ]] || die "--server-port requires a value"
            SERVER_PORT="$2"; shift 2 ;;
        --server-port=*) SERVER_PORT="${1#*=}"; shift ;;
        --known-hosts)
            [[ $# -ge 2 ]] || die "--known-hosts requires a value"
            KNOWN_HOSTS="$2"; shift 2 ;;
        --known-hosts=*) KNOWN_HOSTS="${1#*=}"; shift ;;
        --device-known-hosts)
            [[ $# -ge 2 ]] || die "--device-known-hosts requires a value"
            DEVICE_KNOWN_HOSTS="$2"; shift 2 ;;
        --device-known-hosts=*) DEVICE_KNOWN_HOSTS="${1#*=}"; shift ;;
        --approved-key-a)
            [[ $# -ge 2 ]] || die "--approved-key-a requires a value"
            KEY_A="$2"; shift 2 ;;
        --approved-key-a=*) KEY_A="${1#*=}"; shift ;;
        --slot-a)
            [[ $# -ge 2 ]] || die "--slot-a requires a value"
            SLOT_A="$2"; shift 2 ;;
        --slot-a=*) SLOT_A="${1#*=}"; shift ;;
        --alias-a)
            [[ $# -ge 2 ]] || die "--alias-a requires a value"
            ALIAS_A="$2"; shift 2 ;;
        --alias-a=*) ALIAS_A="${1#*=}"; shift ;;
        --approved-key-b)
            [[ $# -ge 2 ]] || die "--approved-key-b requires a value"
            KEY_B="$2"; shift 2 ;;
        --approved-key-b=*) KEY_B="${1#*=}"; shift ;;
        --slot-b)
            [[ $# -ge 2 ]] || die "--slot-b requires a value"
            SLOT_B="$2"; shift 2 ;;
        --slot-b=*) SLOT_B="${1#*=}"; shift ;;
        --alias-b)
            [[ $# -ge 2 ]] || die "--alias-b requires a value"
            ALIAS_B="$2"; shift 2 ;;
        --alias-b=*) ALIAS_B="${1#*=}"; shift ;;
        --enrollment-key)
            [[ $# -ge 2 ]] || die "--enrollment-key requires a value"
            ENROLLMENT_KEY="$2"; shift 2 ;;
        --enrollment-key=*) ENROLLMENT_KEY="${1#*=}"; shift ;;
        --revssh-bin)
            [[ $# -ge 2 ]] || die "--revssh-bin requires a value"
            REVSSH_BIN="$2"; shift 2 ;;
        --revssh-bin=*) REVSSH_BIN="${1#*=}"; shift ;;
        --pending-dir)
            [[ $# -ge 2 ]] || die "--pending-dir requires a value"
            PENDING_DIR="$2"; shift 2 ;;
        --pending-dir=*) PENDING_DIR="${1#*=}"; shift ;;
        --client-ssh-config)
            [[ $# -ge 2 ]] || die "--client-ssh-config requires a value"
            CLIENT_SSH_CONFIG="$2"; shift 2 ;;
        --client-ssh-config=*) CLIENT_SSH_CONFIG="${1#*=}"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1 (use --help)" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "must run as root on the cloud host"
[[ -n "$SERVER_HOST" ]] || die "--server-host is required"
[[ -r "$KNOWN_HOSTS" ]] || die "known_hosts not readable: $KNOWN_HOSTS"
[[ -z "$DEVICE_KNOWN_HOSTS" || -r "$DEVICE_KNOWN_HOSTS" ]] || die "--device-known-hosts not readable: $DEVICE_KNOWN_HOSTS"
[[ -n "$KEY_A" && -r "$KEY_A" ]] || die "--approved-key-a is required/readable"
[[ -n "$KEY_B" && -r "$KEY_B" ]] || die "--approved-key-b is required/readable"
[[ -n "$ENROLLMENT_KEY" && -r "$ENROLLMENT_KEY" ]] || die "--enrollment-key is required/readable"
[[ -n "$SLOT_A" && -n "$SLOT_B" ]] || die "--slot-a and --slot-b are required"
[[ -n "$ALIAS_A" && -n "$ALIAS_B" ]] || die "--alias-a and --alias-b are required"
[[ "$SLOT_A" != "$SLOT_B" ]] || die "--slot-a and --slot-b must be distinct"
[[ "$SLOT_A" =~ ^127\.0\.1\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$ ]] || die "invalid --slot-a: $SLOT_A"
[[ "$SLOT_B" =~ ^127\.0\.1\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$ ]] || die "invalid --slot-b: $SLOT_B"
[[ -d "$PENDING_DIR" ]] || die "pending dir not found: $PENDING_DIR"
[[ -x "$REVSSH_BIN" ]] || die "revssh binary not executable: $REVSSH_BIN"

for cmd in ssh ssh-keygen sshd ss sftp timeout awk grep sed sha256sum find sort xargs tr base64 python3 date; do
    command -v "$cmd" >/dev/null 2>&1 || die "required command missing: $cmd"
done

PROBE_TMP="$(mktemp -d)"
log "probe temp dir: $PROBE_TMP"

SSH_BASE_OPTS=(
    -o BatchMode=yes
    -o StrictHostKeyChecking=yes
    -o UserKnownHostsFile="$KNOWN_HOSTS"
    -o ConnectTimeout=8
    -p "$SERVER_PORT"
)
SSH_KEY_OPTS=(
    "${SSH_BASE_OPTS[@]}"
    -o IdentitiesOnly=yes
    -o PreferredAuthentications=publickey
    -o PasswordAuthentication=no
    -o KbdInteractiveAuthentication=no
)
ALIAS_SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=yes)
if [[ -n "$DEVICE_KNOWN_HOSTS" ]]; then
    ALIAS_SSH_OPTS+=(-o UserKnownHostsFile="$DEVICE_KNOWN_HOSTS")
fi
if [[ -n "$CLIENT_SSH_CONFIG" ]]; then
    ALIAS_SSH_OPTS+=(-F "$CLIENT_SSH_CONFIG")
fi

target_addr() { printf '%s@%s' "$TUNNEL_USER" "$SERVER_HOST"; }
slot_addr() { printf '%s:2222' "$1"; }

slot_listening() {
    local addr="$1"
    ss -ltnH '( sport = :2222 )' 2>/dev/null | awk '{print $4}' | grep -qxF "$addr"
}

wait_slot_state() {
    local slot="$1" want="$2" i
    local addr
    addr="$(slot_addr "$slot")"
    for ((i = 0; i < 30; i++)); do
        if slot_listening "$addr"; then
            [[ "$want" == 1 ]] && return 0
        else
            [[ "$want" == 0 ]] && return 0
        fi
        sleep 0.2
    done
    return 1
}

count_2222_addr() {
    local addr="$1"
    ss -ltnH '( sport = :2222 )' 2>/dev/null | awk '{print $4}' | grep -cxF "$addr"
}

count_listen_port() {
    local port="$1"
    ss -ltnH "( sport = :$port )" 2>/dev/null | awk '{print $4}' | grep -cxE ".*:${port}\$"
}

count_2222_all() {
    ss -ltnH '( sport = :2222 )' 2>/dev/null | awk '{print $4}' | wc -l | tr -d ' '
}

# Sets SPAWNED_PID in the current shell (never use command substitution).
spawn_tunnel() {
    local key="$1" slot="$2" logfile="$3"
    ssh "${SSH_KEY_OPTS[@]}" -i "$key" -N -o ExitOnForwardFailure=yes \
        -R "${slot}:2222:127.0.0.1:22" "$(target_addr)" >"$logfile" 2>&1 &
    SPAWNED_PID=$!
    BG_PIDS+=("$SPAWNED_PID")
}

stop_pid() {
    local pid="$1"
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}

now_ms() { date +%s%3N; }

# Prove KEY_A itself authenticates and is bound to SLOT_A via the get-slot path.
verify_approved_key_auth() {
    local label="$1" out err rc want
    err="$PROBE_TMP/${label}_getslot.err"
    want="$(slot_addr "$SLOT_A")"
    out="$(timeout 10 ssh "${SSH_KEY_OPTS[@]}" -i "$KEY_A" "$(target_addr)" get-slot </dev/null 2>"$err")"
    rc=$?
    if [[ $rc -eq 0 && "$out" == "$want" ]]; then
        pass "$label: approved key A authenticated via get-slot -> $out"
        return 0
    fi
    fail "$label: approved key A get-slot check failed (rc=$rc want=$want out=$(tr '\n' ' ' <<< "$out") err=$(tr '\n' ' ' < "$err" 2>/dev/null))"
    return 1
}

# Shared post-auth gate for negative probes.
# PROBE_ERR explains failure; nonzero=1 requires rc != 0; rc=124 always fails.
neg_stage_ok() {
    local logfile="$1" rc="$2" nonzero="${3:-1}"
    PROBE_ERR=""
    if [[ "$rc" -eq 124 ]]; then
        PROBE_ERR="timeout rc=124"
        return 1
    fi
    if ! grep -qE 'Authenticated to ' "$logfile" 2>/dev/null; then
        PROBE_ERR="not authenticated (rc=$rc)"
        return 1
    fi
    if [[ "$nonzero" == 1 && "$rc" -eq 0 ]]; then
        PROBE_ERR="unexpected success rc=0"
        return 1
    fi
    return 0
}

# ------------------------------------------------------------------ V-1-2
probe_v1_2() {
    printf '=== V-1-2 2222 listener scope ===\n'
    local out bad count
    out="$(ss -ltnH '( sport = :2222 )' 2>/dev/null)"
    bad=0
    count=0
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        local addr
        addr="$(awk '{print $4}' <<< "$line")"
        count=$((count + 1))
        if [[ ! "$addr" =~ ^127\.0\.1\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4]):2222$ ]]; then
            bad=1
            printf '        disallowed 2222 listener: %s\n' "$addr"
        fi
    done <<< "$out"

    if [[ $count -gt 0 && $bad -eq 0 ]]; then
        pass "V-1-2 existing 2222 listeners all in 127.0.1.1..254:2222 ($count)"
        return 0
    fi
    if [[ $count -gt 0 && $bad -ne 0 ]]; then
        fail "V-1-2 disallowed 2222 listener address present"
        return 0
    fi

    # No listener present: bring up a transient approved tunnel and verify it
    # appears only on its slot and disappears after stop (positive+negative).
    local log_slot_addr pid
    log_slot_addr="$(slot_addr "$SLOT_A")"
    spawn_tunnel "$KEY_A" "$SLOT_A" "$PROBE_TMP/v1_2.log"
    pid="$SPAWNED_PID"
    if wait_slot_state "$SLOT_A" 1; then
        if [[ "$(count_2222_all)" == "1" && "$(count_2222_addr "$log_slot_addr")" == "1" ]]; then
            stop_pid "$pid"
            if wait_slot_state "$SLOT_A" 0; then
                pass "V-1-2 transient tunnel appeared only at $log_slot_addr and disappeared on stop"
            else
                fail "V-1-2 transient listener did not disappear on stop"
            fi
        else
            stop_pid "$pid"
            fail "V-1-2 transient tunnel listener scope unexpected"
        fi
    else
        stop_pid "$pid"
        fail "V-1-2 transient tunnel did not create listener at $log_slot_addr"
    fi
}

# ------------------------------------------------------------------ V-2-1
check_effective_tunnel_r_config() {
    local dump bad pat
    if ! dump="$(sshd -T -C user=tunnel-r 2>/dev/null)"; then
        fail "V-2-1 sshd -T -C user=tunnel-r failed"
        return
    fi
    bad=0
    for pat in \
        '^authorizedkeysfile[[:space:]]+none$' \
        '^authorizedkeyscommand[[:space:]]+.*revssh[[:space:]]+akc' \
        '^authorizedkeyscommanduser[[:space:]]+revssh-auth$' \
        '^allowtcpforwarding[[:space:]]+remote$' \
        '^allowstreamlocalforwarding[[:space:]]+no$' \
        '^permittunnel[[:space:]]+no$' \
        '^permitopen[[:space:]]+none$' \
        '^gatewayports[[:space:]]+clientspecified$' \
        '^permittty[[:space:]]+no$' \
        '^x11forwarding[[:space:]]+no$' \
        '^allowagentforwarding[[:space:]]+no$' \
        '^passwordauthentication[[:space:]]+no$' \
        '^kbdinteractiveauthentication[[:space:]]+no$' \
        '^clientaliveinterval[[:space:]]+5$' \
        '^clientalivecountmax[[:space:]]+3$'; do
        if ! grep -qiE "$pat" <<< "$dump"; then
            bad=1
            printf '        missing effective directive: %s\n' "$pat"
        fi
    done
    record "$((1 - bad))" "V-2-1 effective config baseline (sshd -T -C user=tunnel-r)"
}

probe_v2_1() {
    printf '=== V-2-1 approved-key authority boundaries ===\n'
    verify_approved_key_auth "V-2-1" || return 0
    check_effective_tunnel_r_config

    local pos_pid="" pos_started=0
    local slot_a_addr
    slot_a_addr="$(slot_addr "$SLOT_A")"
    if slot_listening "$slot_a_addr"; then
        pass "V-2-1 positive control: existing approved listener at $slot_a_addr"
    else
        spawn_tunnel "$KEY_A" "$SLOT_A" "$PROBE_TMP/v2_1_positive.log"
        pos_pid="$SPAWNED_PID"
        if wait_slot_state "$SLOT_A" 1; then
            pass "V-2-1 positive control: approved key A built tunnel at $slot_a_addr"
            pos_started=1
        else
            stop_pid "$pos_pid"
            fail "V-2-1 positive control: approved key A could not build tunnel (see $PROBE_TMP/v2_1_positive.log)"
        fi
    fi

    # Interactive shell must not yield a shell (post-auth + forced get-slot/deny).
    local shell_log="$PROBE_TMP/v2_1_shell.log" shell_rc shell_explicit=0
    printf 'echo REVSSH_SHELL_PROBE\n' | timeout 10 ssh -v "${SSH_KEY_OPTS[@]}" -i "$KEY_A" "$(target_addr)" >"$shell_log" 2>&1
    shell_rc=$?
    if grep -qxF "$slot_a_addr" "$shell_log" || grep -q 'revssh-shell: command denied' "$shell_log"; then
        shell_explicit=1
    fi
    if ! neg_stage_ok "$shell_log" "$shell_rc" 0; then
        fail "V-2-1 interactive shell probe failed before/at auth ($PROBE_ERR)"
    elif grep -q 'REVSSH_SHELL_PROBE' "$shell_log" || grep -qE '(^|[[:space:]])(uid|gid)=|^[^ ]*[$#][[:space:]]*$' "$shell_log"; then
        fail "V-2-1 interactive shell probe obtained shell output (rc=$shell_rc)"
    elif [[ $shell_explicit -ne 1 ]]; then
        fail "V-2-1 interactive shell probe missing forced get-slot/deny semantics"
    else
        pass "V-2-1 interactive shell denied (authenticated; forced command only)"
    fi

    # Shell command must be denied with explicit revssh-shell message.
    local sh_log="$PROBE_TMP/v2_1_sh.log" sh_rc
    timeout 10 ssh -v "${SSH_KEY_OPTS[@]}" -i "$KEY_A" "$(target_addr)" \
        "sh -c 'echo REVSSH_SHELL_CMD_PROBE'" </dev/null >"$sh_log" 2>&1
    sh_rc=$?
    if ! neg_stage_ok "$sh_log" "$sh_rc" 1; then
        fail "V-2-1 shell command probe failed ($PROBE_ERR)"
    elif grep -vE '^debug[0-9]:' "$sh_log" | grep -q 'REVSSH_SHELL_CMD_PROBE' || ! grep -q 'revssh-shell: command denied' "$sh_log"; then
        fail "V-2-1 shell command not explicitly denied (rc=$sh_rc)"
    else
        pass "V-2-1 shell command denied (rc=$sh_rc)"
    fi

    # Arbitrary remote command must be denied with explicit message.
    local cmd_log="$PROBE_TMP/v2_1_id.log" cmd_rc
    timeout 10 ssh -v "${SSH_KEY_OPTS[@]}" -i "$KEY_A" "$(target_addr)" id </dev/null >"$cmd_log" 2>&1
    cmd_rc=$?
    if ! neg_stage_ok "$cmd_log" "$cmd_rc" 1; then
        fail "V-2-1 arbitrary command 'id' probe failed ($PROBE_ERR)"
    elif grep -qE 'uid=[0-9]+' "$cmd_log" || ! grep -q 'revssh-shell: command denied' "$cmd_log"; then
        fail "V-2-1 arbitrary command 'id' not explicitly denied (rc=$cmd_rc)"
    else
        pass "V-2-1 arbitrary command 'id' denied (rc=$cmd_rc)"
    fi

    # PTY request (-tt) must be denied with explicit PTY allocation failure.
    local pty_log="$PROBE_TMP/v2_1_pty.log" pty_rc
    printf 'echo REVSSH_PTY_PROBE\n' | timeout 10 ssh -v -tt "${SSH_KEY_OPTS[@]}" -i "$KEY_A" "$(target_addr)" >"$pty_log" 2>&1
    pty_rc=$?
    if ! neg_stage_ok "$pty_log" "$pty_rc" 0; then
        fail "V-2-1 PTY request (-tt) probe failed ($PROBE_ERR)"
    elif grep -q 'REVSSH_PTY_PROBE' "$pty_log"; then
        fail "V-2-1 PTY request (-tt) obtained PTY/shell output"
    elif ! grep -qi 'PTY allocation request failed' "$pty_log"; then
        fail "V-2-1 PTY request (-tt) missing explicit PTY allocation failure (rc=$pty_rc)"
    else
        pass "V-2-1 PTY request (-tt) denied"
    fi

    # X11 forwarding request must be denied.
    local x_log="$PROBE_TMP/v2_1_x11.log" x_rc
    DISPLAY="${DISPLAY:-:99}" timeout 10 ssh -v -X "${SSH_KEY_OPTS[@]}" -i "$KEY_A" "$(target_addr)" true </dev/null >"$x_log" 2>&1
    x_rc=$?
    if ! neg_stage_ok "$x_log" "$x_rc" 0; then
        fail "V-2-1 X11 forwarding (-X) probe failed ($PROBE_ERR)"
    elif grep -q 'DISPLAY=' "$x_log" || ! grep -qiE 'X11 forwarding.*(failed|disabled|refused|not permitted)' "$x_log"; then
        fail "V-2-1 X11 forwarding (-X) not explicitly denied (rc=$x_rc)"
    else
        pass "V-2-1 X11 forwarding (-X) denied"
    fi

    # Agent forwarding: authenticated live request must not expose agent.
    local a_log="$PROBE_TMP/v2_1_agent.log" a_rc
    timeout 10 ssh -v -A "${SSH_KEY_OPTS[@]}" -i "$KEY_A" "$(target_addr)" true </dev/null >"$a_log" 2>&1
    a_rc=$?
    if ! neg_stage_ok "$a_log" "$a_rc" 0; then
        fail "V-2-1 agent forwarding (-A) probe failed ($PROBE_ERR)"
    elif grep -q 'SSH_AUTH_SOCK=' "$a_log" || ! grep -qiE '^allowagentforwarding no$' <<< "$(sshd -T -C user=tunnel-r 2>/dev/null)"; then
        fail "V-2-1 agent forwarding (-A) exposure detected (rc=$a_rc)"
    else
        pass "V-2-1 agent forwarding (-A) not exposed (authenticated, config allowagentforwarding no)"
    fi

    # -L local forwarding must be denied at the server channel.
    local l_log="$PROBE_TMP/v2_1_L.log"
    if ss -ltnH '( sport = :18830 )' 2>/dev/null | grep -q .; then
        fail "V-2-1 local port 18830 already in use before -L probe"
    else
        ssh "${SSH_KEY_OPTS[@]}" -v -i "$KEY_A" -N -o ExitOnForwardFailure=yes \
            -L 127.0.0.1:18830:127.0.0.1:1883 "$(target_addr)" >"$l_log" 2>&1 &
        local l_pid=$!
        BG_PIDS+=("$l_pid")
        local l_ready=0 i
        for ((i = 0; i < 25; i++)); do
            if ss -ltnH '( sport = :18830 )' 2>/dev/null | grep -q .; then
                l_ready=1
                break
            fi
            kill -0 "$l_pid" 2>/dev/null || break
            sleep 0.2
        done
        if [[ $l_ready == 1 ]]; then
            (exec 3<>/dev/tcp/127.0.0.1/18830) 2>/dev/null || true
            sleep 0.5
            stop_pid "$l_pid"
            if ! neg_stage_ok "$l_log" 0 0; then
                fail "V-2-1 local forwarding (-L) probe failed ($PROBE_ERR)"
            elif ! grep -qiE 'administratively prohibited|open failed|remote port forwarding failed|not permitted|refused' "$l_log"; then
                fail "V-2-1 local forwarding (-L) missing explicit server denial semantics"
            elif ss -ltnH '( sport = :18830 )' 2>/dev/null | grep -q .; then
                fail "V-2-1 local forwarding (-L) left local listener 18830 behind"
            else
                pass "V-2-1 local forwarding (-L 18830->1883) denied by server (authenticated)"
            fi
        else
            stop_pid "$l_pid"
            if ! neg_stage_ok "$l_log" 0 0; then
                fail "V-2-1 local forwarding (-L) probe failed ($PROBE_ERR)"
            elif ! grep -qiE 'administratively prohibited|open failed|remote port forwarding failed|not permitted|refused' "$l_log"; then
                fail "V-2-1 local forwarding (-L) listener never appeared and denial not shown"
            else
                pass "V-2-1 local forwarding (-L) rejected at setup (authenticated; explicit denial)"
            fi
        fi
    fi

    # -D dynamic forwarding must be denied (SOCKS5 connect attempt fails).
    local d_log="$PROBE_TMP/v2_1_D.log"
    if ss -ltnH '( sport = :10800 )' 2>/dev/null | grep -q .; then
        fail "V-2-1 local port 10800 already in use before -D probe"
    else
        ssh "${SSH_KEY_OPTS[@]}" -v -i "$KEY_A" -N -o ExitOnForwardFailure=yes \
            -D 127.0.0.1:10800 "$(target_addr)" >"$d_log" 2>&1 &
        local d_pid=$!
        BG_PIDS+=("$d_pid")
        local d_ready=0 i
        for ((i = 0; i < 25; i++)); do
            if ss -ltnH '( sport = :10800 )' 2>/dev/null | grep -q .; then
                d_ready=1
                break
            fi
            kill -0 "$d_pid" 2>/dev/null || break
            sleep 0.2
        done
        if [[ $d_ready == 1 ]]; then
            local socks_rc=1
            python3 - 127.0.0.1 10800 127.0.0.1 1883 <<'PY'
import socket, struct, sys
proxy_host, proxy_port, tgt_host, tgt_port = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
s = socket.socket()
s.settimeout(2.0)
try:
    s.connect((proxy_host, proxy_port))
    s.sendall(b"\x05\x01\x00")
    r = s.recv(2)
    if len(r) < 2 or r[0] != 5:
        sys.exit(1)
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(tgt_host) + struct.pack("!H", tgt_port))
    r = s.recv(4)
    if len(r) >= 2 and r[1] == 0:
        sys.exit(0)  # unexpected success
    sys.exit(1)
except Exception:
    sys.exit(1)
finally:
    try: s.close()
    except Exception: pass
PY
            socks_rc=$?
            sleep 0.3
            stop_pid "$d_pid"
            if ! neg_stage_ok "$d_log" 0 0; then
                fail "V-2-1 dynamic forwarding (-D) probe failed ($PROBE_ERR)"
            elif [[ $socks_rc -eq 0 ]]; then
                fail "V-2-1 dynamic forwarding (-D) SOCKS5 connect unexpectedly succeeded"
            elif ! grep -qiE 'administratively prohibited|open failed|remote port forwarding failed|not permitted|refused' "$d_log"; then
                fail "V-2-1 dynamic forwarding (-D) missing explicit server denial semantics"
            elif ss -ltnH '( sport = :10800 )' 2>/dev/null | grep -q .; then
                fail "V-2-1 dynamic forwarding (-D) left local listener 10800 behind"
            else
                pass "V-2-1 dynamic forwarding (-D) denied by server (authenticated)"
            fi
        else
            stop_pid "$d_pid"
            if ! neg_stage_ok "$d_log" 0 0; then
                fail "V-2-1 dynamic forwarding (-D) probe failed ($PROBE_ERR)"
            elif ! grep -qiE 'administratively prohibited|open failed|remote port forwarding failed|not permitted|refused' "$d_log"; then
                fail "V-2-1 dynamic forwarding (-D) listener never appeared and denial not shown"
            else
                pass "V-2-1 dynamic forwarding (-D) rejected at setup (authenticated; explicit denial)"
            fi
        fi
    fi

    # -W stdio forwarding must fail with explicit denial.
    local w_log="$PROBE_TMP/v2_1_W.log" w_rc
    timeout 8 ssh -v "${SSH_KEY_OPTS[@]}" -i "$KEY_A" -W 127.0.0.1:1883 \
        "$(target_addr)" </dev/null >"$w_log" 2>&1
    w_rc=$?
    if ! neg_stage_ok "$w_log" "$w_rc" 1; then
        fail "V-2-1 -W 127.0.0.1:1883 probe failed ($PROBE_ERR)"
    elif ! grep -qiE 'administratively prohibited|open failed|remote port forwarding failed|not permitted|refused' "$w_log"; then
        fail "V-2-1 -W 127.0.0.1:1883 missing explicit denial semantics (rc=$w_rc)"
    else
        pass "V-2-1 -W 127.0.0.1:1883 denied (rc=$w_rc)"
    fi

    # sftp subsystem must fail with explicit denial/protocol rejection.
    local sftp_batch="$PROBE_TMP/sftp.batch" s_log="$PROBE_TMP/v2_1_sftp.log" s_rc
    printf 'ls /\n' > "$sftp_batch"
    timeout 10 sftp -v -b "$sftp_batch" \
        -o BatchMode=yes -o IdentitiesOnly=yes -o PreferredAuthentications=publickey \
        -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KNOWN_HOSTS" \
        -o ConnectTimeout=8 -i "$KEY_A" -P "$SERVER_PORT" "$(target_addr)" >"$s_log" 2>&1
    s_rc=$?
    if ! neg_stage_ok "$s_log" "$s_rc" 1; then
        fail "V-2-1 sftp subsystem probe failed ($PROBE_ERR)"
    elif ! grep -qiE 'revssh-shell: command denied|Connection closed|Received message too long|Subsystem request failed|administratively prohibited|open failed|not permitted|refused' "$s_log"; then
        fail "V-2-1 sftp subsystem missing explicit rejection semantics (rc=$s_rc)"
    else
        pass "V-2-1 sftp subsystem denied (rc=$s_rc)"
    fi

    # Password / keyboard-interactive auth methods must be absent.
    local auth_log="$PROBE_TMP/v2_1_auth.log" auth_rc
    timeout 10 ssh "${SSH_BASE_OPTS[@]}" -v -o PreferredAuthentications=none -o PubkeyAuthentication=no \
        "$(target_addr)" true >"$auth_log" 2>&1
    auth_rc=$?
    if [[ $auth_rc -eq 124 ]]; then
        fail "V-2-1 auth methods probe timed out (rc=124)"
    elif [[ $auth_rc -ne 0 ]] && grep -qi 'Authentications that can continue:' "$auth_log" && \
         ! grep -qiE 'Authentications that can continue:.*password|Authentications that can continue:.*keyboard' "$auth_log" && \
         grep -qiE 'Authentications that can continue:.*publickey' "$auth_log"; then
        pass "V-2-1 auth methods exclude password/keyboard-interactive (rc=$auth_rc)"
    else
        fail "V-2-1 auth methods check failed or exposes password (rc=$auth_rc)"
    fi

    if [[ "$pos_started" == 1 && -n "$pos_pid" ]]; then
        stop_pid "$pos_pid"
        if wait_slot_state "$SLOT_A" 0; then
            pass "V-2-1 positive-control tunnel released $slot_a_addr on stop"
        else
            fail "V-2-1 positive-control listener did not disappear after stop"
        fi
    fi
}

# ------------------------------------------------------------------ V-2-2
probe_v2_2() {
    printf '=== V-2-2 per-device listen whitelist ===\n'
    verify_approved_key_auth "V-2-2" || return 0
    local slot_a_addr slot_b_addr
    slot_a_addr="$(slot_addr "$SLOT_A")"
    slot_b_addr="$(slot_addr "$SLOT_B")"

    if slot_listening "$slot_a_addr"; then
        pass "V-2-2 positive control: own slot $slot_a_addr already listening"
    else
        local p logf
        logf="$PROBE_TMP/v2_2_positive.log"
        spawn_tunnel "$KEY_A" "$SLOT_A" "$logf"
        p="$SPAWNED_PID"
        if wait_slot_state "$SLOT_A" 1; then
            pass "V-2-2 positive control: own slot $slot_a_addr bind succeeded"
            stop_pid "$p"
            wait_slot_state "$SLOT_A" 0 || fail "V-2-2 positive-control listener did not disappear"
        else
            stop_pid "$p"
            fail "V-2-2 positive control: own slot $slot_a_addr bind failed"
        fi
    fi

    local targets=(
        "0.0.0.0:2222"
        "[::1]:2222"
        "127.0.0.1:2222"
        "127.0.1.250:2222"
        "${SLOT_B}:2222"
        "${SLOT_A}:2223"
    )
    local t before after logf rc
    local idx=0
    for t in "${targets[@]}"; do
        idx=$((idx + 1))
        logf="$PROBE_TMP/v2_2_neg_${idx}.log"
        if [[ "$t" == *":2223" ]]; then
            before="$(count_listen_port 2223)"
        else
            before="$(count_2222_addr "$t")"
        fi
        timeout 8 ssh -v "${SSH_KEY_OPTS[@]}" -i "$KEY_A" -N -o ExitOnForwardFailure=yes \
            -R "${t}:127.0.0.1:22" "$(target_addr)" </dev/null >"$logf" 2>&1
        rc=$?
        if [[ "$t" == *":2223" ]]; then
            after="$(count_listen_port 2223)"
        else
            after="$(count_2222_addr "$t")"
        fi
        if ! neg_stage_ok "$logf" "$rc" 1; then
            fail "V-2-2 -R $t probe failed ($PROBE_ERR)"
        elif [[ "$after" != "$before" ]]; then
            fail "V-2-2 -R $t created a new listener"
        elif ! grep -qiE 'remote port forwarding failed|administratively prohibited|open failed|not permitted|refused' "$logf"; then
            fail "V-2-2 -R $t missing explicit server denial semantics (rc=$rc)"
        else
            pass "V-2-2 -R $t denied (rc=$rc, authenticated)"
        fi
    done
}

# ------------------------------------------------------------------ V-3-2
snapshot_pending() {
    find "$PENDING_DIR" -maxdepth 1 -type f -print0 2>/dev/null | sort -z | xargs -0 -r sha256sum 2>/dev/null
}
count_pending() {
    find "$PENDING_DIR" -maxdepth 1 -type f -name '*.json' ! -name '.*' 2>/dev/null | wc -l | tr -d ' '
}

probe_v3_2() {
    printf '=== V-3-2 unauthorized random keys must not pollute pending ===\n'
    local before_count before_snap after_count after_snap
    before_count="$(count_pending)"
    before_snap="$(snapshot_pending)"
    local random_ok=1 i key pub rc
    for ((i = 1; i <= 20; i++)); do
        key="$PROBE_TMP/rand_${i}"
        ssh-keygen -q -t ed25519 -N '' -C "revssh-random-$i" -f "$key" || die "ssh-keygen random failed"
        pub="$(cut -d' ' -f2 "$key.pub")"
        timeout 8 ssh "${SSH_KEY_OPTS[@]}" -i "$key" "$(target_addr)" true </dev/null >/dev/null 2>&1
        rc=$?
        if [[ $rc -eq 0 || $rc -eq 124 ]]; then
            random_ok=0
            printf '        20x random key iteration %d unexpected rc=%d\n' "$i" "$rc"
        fi
    done
    after_count="$(count_pending)"
    after_snap="$(snapshot_pending)"
    if [[ $random_ok == 1 ]]; then
        pass "V-3-2 20/20 random unauthorized keys rejected at auth layer"
    else
        fail "V-3-2 one or more random keys were not cleanly rejected"
    fi
    if [[ "$before_count" == "$after_count" && "$before_snap" == "$after_snap" ]]; then
        pass "V-3-2 pending count/content unchanged ($before_count files)"
    else
        fail "V-3-2 pending changed (count $before_count -> $after_count)"
    fi

    # Positive control: valid enrollment key adds exactly one pending entry.
    local newkey="$PROBE_TMP/enroll_new"
    ssh-keygen -q -t ed25519 -N '' -C "revssh-probe-enroll" -f "$newkey" || die "ssh-keygen enrollment key failed"
    local newpub newfp out enroll_rc hex
    newpub="$(cut -d' ' -f2 "$newkey.pub")"
    newfp="$(ssh-keygen -lf "$newkey.pub" | awk '{print $2}')"
    before_count="$(count_pending)"
    out="$(timeout 10 ssh "${SSH_KEY_OPTS[@]}" -i "$ENROLLMENT_KEY" "$(target_addr)" \
        "enroll ssh-ed25519 ${newpub}" </dev/null 2>&1)"
    enroll_rc=$?
    after_count="$(count_pending)"
    hex="$(printf '%s' "$newpub" | base64 -d 2>/dev/null | sha256sum | awk '{print $1}')"
    if [[ $enroll_rc -eq 0 && "$out" == *"PENDING ${newfp}"* && "$after_count" -eq $((before_count + 1)) ]]; then
        pass "V-3-2 positive control: enrollment added exactly 1 pending entry ($newfp)"
    else
        fail "V-3-2 positive control failed (rc=$enroll_rc count $before_count->$after_count out=$(tr '\n' ' ' <<< "$out"))"
    fi
    if [[ -n "$hex" && -f "$PENDING_DIR/${hex}.json" ]]; then
        pass "V-3-2 pending spool file present: $PENDING_DIR/${hex}.json"
    else
        fail "V-3-2 pending spool file missing for $newfp (expected ${hex}.json)"
    fi
    log "V-3-2 positive-control pending fingerprint left for cleanup: $newfp"
}

# ------------------------------------------------------------------ V-3-3
probe_v3_3() {
    printf '=== V-3-3 dual-key active revoke ===\n'
    verify_approved_key_auth "V-3-3" || return 0
    local slot_a_addr slot_b_addr
    slot_a_addr="$(slot_addr "$SLOT_A")"
    slot_b_addr="$(slot_addr "$SLOT_B")"

    if ! slot_listening "$slot_a_addr"; then
        fail "V-3-3 prerequisite: device A slot $slot_a_addr not listening"
        return
    fi
    if ! slot_listening "$slot_b_addr"; then
        fail "V-3-3 prerequisite: device B slot $slot_b_addr not listening"
        return
    fi
    pass "V-3-3 prerequisite: A/B listeners present ($slot_a_addr, $slot_b_addr)"

    local b_before_log="$PROBE_TMP/v3_3_b_before.log" b_before_rc
    timeout 10 ssh "${ALIAS_SSH_OPTS[@]}" "$ALIAS_B" true >"$b_before_log" 2>&1
    b_before_rc=$?
    if [[ $b_before_rc -eq 0 ]]; then
        pass "V-3-3 prerequisite: ssh $ALIAS_B works before revoke (rc=0)"
    else
        fail "V-3-3 prerequisite: ssh $ALIAS_B failed before revoke (rc=$b_before_rc)"
    fi

    local a_before_log="$PROBE_TMP/v3_3_a_before.log" a_before_rc
    timeout 10 ssh "${ALIAS_SSH_OPTS[@]}" "$ALIAS_A" true >"$a_before_log" 2>&1
    a_before_rc=$?
    if [[ $a_before_rc -eq 0 ]]; then
        pass "V-3-3 prerequisite: ssh $ALIAS_A works before revoke (rc=0)"
    else
        fail "V-3-3 prerequisite: ssh $ALIAS_A failed before revoke (rc=$a_before_rc)"
    fi

    # Timer MUST cover the revoke call itself; timeout 10 is never a pass.
    local start_ms rev_out rev_rc
    start_ms="$(now_ms)"
    rev_out="$(timeout 10 "$REVSSH_BIN" revoke "$ALIAS_A" 2>&1)"
    rev_rc=$?
    if [[ $rev_rc -eq 124 ]]; then
        fail "V-3-3 revssh revoke $ALIAS_A timed out (rc=124)"
        return
    fi
    if [[ $rev_rc -ne 0 ]]; then
        fail "V-3-3 revssh revoke $ALIAS_A failed (rc=$rev_rc out=$(tr '\n' ' ' <<< "$rev_out"))"
        return
    fi
    pass "V-3-3 revssh revoke $ALIAS_A rc=0"

    local now_msv elapsed_ms=99999 gone=0 i
    for ((i = 0; i < 30; i++)); do
        if ! slot_listening "$slot_a_addr"; then
            gone=1
            now_msv="$(now_ms)"
            elapsed_ms=$((now_msv - start_ms))
            break
        fi
        now_msv="$(now_ms)"
        if (( now_msv - start_ms >= 5000 )); then
            elapsed_ms=$((now_msv - start_ms))
            break
        fi
        sleep 0.2
    done
    if [[ $gone == 1 && $elapsed_ms -le 5000 ]]; then
        pass "V-3-3 A old tunnel actively disconnected in ${elapsed_ms}ms from revoke start (<=5000ms)"
    else
        fail "V-3-3 A old tunnel not disconnected within 5s from revoke start (elapsed=${elapsed_ms}ms)"
    fi

    if slot_listening "$slot_b_addr"; then
        pass "V-3-3 B listener $slot_b_addr remained throughout revoke"
    else
        fail "V-3-3 B listener $slot_b_addr disappeared after A revoke"
    fi

    local b_after_log="$PROBE_TMP/v3_3_b_after.log" b_after_rc
    timeout 10 ssh "${ALIAS_SSH_OPTS[@]}" "$ALIAS_B" true >"$b_after_log" 2>&1
    b_after_rc=$?
    if [[ $b_after_rc -eq 0 ]]; then
        pass "V-3-3 ssh $ALIAS_B still works after A revoke (rc=0)"
    else
        fail "V-3-3 ssh $ALIAS_B broken after A revoke (rc=$b_after_rc)"
    fi

    local a_after_log="$PROBE_TMP/v3_3_a_after.log" a_after_rc
    timeout 10 ssh "${ALIAS_SSH_OPTS[@]}" "$ALIAS_A" true >"$a_after_log" 2>&1
    a_after_rc=$?
    if [[ $a_after_rc -eq 124 ]]; then
        fail "V-3-3 ssh $ALIAS_A after revoke timed out (rc=124)"
    elif [[ $a_after_rc -ne 0 ]] && grep -qiE 'Connection refused|Connection closed|Connection reset|Closed by remote host|Permission denied|Authentication failed|No route to host|Connection timed out|Operation timed out|kex_exchange_identification|Connection reset by peer|Too many authentication failures|Could not resolve hostname' "$a_after_log"; then
        pass "V-3-3 ssh $ALIAS_A rejected after revoke (rc=$a_after_rc, explicit reject/close/auth semantics)"
    elif [[ $a_after_rc -eq 0 ]]; then
        fail "V-3-3 ssh $ALIAS_A still works after revoke (rc=0)"
    else
        fail "V-3-3 ssh $ALIAS_A after revoke missing explicit reject semantics (rc=$a_after_rc)"
    fi

    local re_log="$PROBE_TMP/v3_3_a_key_reconnect.log" re_rc
    timeout 8 ssh -v "${SSH_KEY_OPTS[@]}" -i "$KEY_A" "$(target_addr)" true </dev/null >"$re_log" 2>&1
    re_rc=$?
    if [[ $re_rc -eq 124 ]]; then
        fail "V-3-3 revoked device A key reconnect probe timed out (rc=124)"
    elif [[ $re_rc -ne 0 ]] && ! grep -qE 'Authenticated to ' "$re_log" && \
         grep -qiE 'Permission denied|Authentication failed|Too many authentication failures|Connection refused|Connection closed|Connection reset|Closed by remote host|No route to host|Connection timed out|kex_exchange_identification' "$re_log"; then
        pass "V-3-3 revoked device A key auth rejected (rc=$re_rc, explicit reject semantics)"
    elif [[ $re_rc -eq 0 ]]; then
        fail "V-3-3 revoked device A key auth still accepted (rc=0)"
    else
        fail "V-3-3 revoked device A key reconnect missing explicit reject semantics (rc=$re_rc)"
    fi
}

probe_v1_2
probe_v2_1
probe_v2_2
probe_v3_2
probe_v3_3

printf '\n=== Summary: PASS=%d FAIL=%d ===\n' "$PASS" "$FAIL"
if [[ $FAIL -gt 0 ]]; then
    printf 'Failed items:\n'
    for n in "${FAILED_NAMES[@]}"; do printf '  - %s\n' "$n"; done
    exit 1
fi
exit 0
