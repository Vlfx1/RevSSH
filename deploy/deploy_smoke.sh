#!/usr/bin/env bash
# RevSSH post-deploy smoke checklist: V-7-1 (zero regression) + V-7-3 (isolated
# syntax-error gate / rollback readiness) + V-5-2 (v0.2.0 installed-binary identity and
# low-privilege read-only gate probes). Read-only on production except for isolated
# /tmp sshd -t checks and a throwaway ssh-keygen probe key under the private tmp dir.
set -uo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CONF_SRC="$SCRIPT_DIR/tunnel-r.conf"
INSTALL_SCRIPT="$SCRIPT_DIR/install.sh"
ROLLBACK_SCRIPT="$SCRIPT_DIR/rollback.sh"
CONF_DST="/etc/ssh/sshd_config.d/tunnel-r.conf"
MAIN_SSHD_CONFIG="/etc/ssh/sshd_config"
BACKUP_ROOT="/var/backups/revssh"

BACKUP_DIR=""
WEBUI_HEALTH_URL="${REVSSH_WEBUI_HEALTH_URL:-http://127.0.0.1:8619/api/health}"
WAKE_LEASE_FILE="${REVSSH_WAKE_LEASE_FILE:-}"
SMOKE_TMP=""

PASS=0
FAIL=0
FAILED_NAMES=()

log()  { printf '[deploy-smoke] %s\n' "$*"; }
die()  { printf '[deploy-smoke][ERROR] %s\n' "$*" >&2; exit 2; }

cleanup() {
    if [[ -n "$SMOKE_TMP" ]]; then rm -rf -- "$SMOKE_TMP"; fi
    return 0
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage: deploy_smoke.sh [--backup-dir DIR] [--webui-health-url URL] [--wake-lease-file PATH]

Environment:
  REVSSH_WEBUI_HEALTH_URL   default http://127.0.0.1:8619/api/health
  REVSSH_WAKE_LEASE_FILE    override auto-detected *-wake-lease.json path
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --backup-dir)
            [[ $# -ge 2 ]] || die "--backup-dir requires a path"
            BACKUP_DIR="$2"; shift 2 ;;
        --backup-dir=*) BACKUP_DIR="${1#*=}"; shift ;;
        --webui-health-url)
            [[ $# -ge 2 ]] || die "--webui-health-url requires a URL"
            WEBUI_HEALTH_URL="$2"; shift 2 ;;
        --webui-health-url=*) WEBUI_HEALTH_URL="${1#*=}"; shift ;;
        --wake-lease-file)
            [[ $# -ge 2 ]] || die "--wake-lease-file requires a path"
            WAKE_LEASE_FILE="$2"; shift 2 ;;
        --wake-lease-file=*) WAKE_LEASE_FILE="${1#*=}"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1 (use --help)" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "must run as root (sshd -T/ufw/docker/ss checks)"
[[ -f "$CONF_SRC" ]] || die "missing $CONF_SRC"
[[ -x "$INSTALL_SCRIPT" || -f "$INSTALL_SCRIPT" ]] || die "missing $INSTALL_SCRIPT"
[[ -f "$ROLLBACK_SCRIPT" ]] || die "missing $ROLLBACK_SCRIPT"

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

if [[ -z "$BACKUP_DIR" ]]; then
    if [[ -d "$BACKUP_ROOT" ]]; then
        BACKUP_DIR="$(find "$BACKUP_ROOT" -mindepth 1 -maxdepth 1 -type d -name 'install-*' -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -n1 | cut -d' ' -f2-)"
    fi
fi

printf '=== V-7-1 zero-regression checklist ===\n'

# 1) Backup completed.
if [[ -n "$BACKUP_DIR" && -d "$BACKUP_DIR" ]]; then
    pass "V-7-1 backup directory present: $BACKUP_DIR"
    if [[ -f "$BACKUP_DIR/sshd_config" && -f "$BACKUP_DIR/sshd-T-user-tunnel.before" ]]; then
        pass "V-7-1 backup contains sshd_config + sshd-T-user-tunnel.before"
    else
        fail "V-7-1 backup directory missing required files"
    fi
else
    fail "V-7-1 backup directory not found (pass --backup-dir)"
fi

# 2) sshd -t.
if command -v sshd >/dev/null 2>&1 && sshd -t >/dev/null 2>&1; then
    pass "V-7-1 sshd -t exits 0"
else
    fail "V-7-1 sshd -t failed or sshd missing"
fi

# 3) Main sshd_config sha256 unchanged vs backup copy.
if [[ -n "$BACKUP_DIR" && -f "$BACKUP_DIR/sshd_config" ]]; then
    cur_sha="$(sha256sum "$MAIN_SSHD_CONFIG" 2>/dev/null | awk '{print $1}')"
    bak_sha="$(sha256sum "$BACKUP_DIR/sshd_config" 2>/dev/null | awk '{print $1}')"
    if [[ -n "$cur_sha" && "$cur_sha" == "$bak_sha" ]]; then
        pass "V-7-1 /etc/ssh/sshd_config sha256 unchanged ($cur_sha)"
    else
        fail "V-7-1 /etc/ssh/sshd_config sha256 changed (now=$cur_sha backup=$bak_sha)"
    fi
else
    fail "V-7-1 cannot verify sshd_config sha256 without backup copy"
fi

# 4) sshd -T -C user=tunnel baseline diff empty (install before/after + current).
if [[ -n "$BACKUP_DIR" && -f "$BACKUP_DIR/sshd-T-user-tunnel.before" ]]; then
    if [[ -f "$BACKUP_DIR/sshd-T-user-tunnel.after" ]] && diff -u "$BACKUP_DIR/sshd-T-user-tunnel.before" "$BACKUP_DIR/sshd-T-user-tunnel.after" >/dev/null 2>&1; then
        pass "V-7-1 install before/after sshd -T -C user=tunnel diff empty"
    elif [[ -f "$BACKUP_DIR/sshd-T-user-tunnel.after" ]]; then
        fail "V-7-1 install sshd -T -C user=tunnel diff non-empty"
    else
        fail "V-7-1 missing sshd-T-user-tunnel.after snapshot"
    fi
    tunnel_now="$(mktemp)"
    if sshd -T -C user=tunnel > "$tunnel_now" 2>/dev/null; then
        if diff -u "$BACKUP_DIR/sshd-T-user-tunnel.before" "$tunnel_now" >/dev/null 2>&1; then
            pass "V-7-1 current sshd -T -C user=tunnel matches pre-install baseline"
        else
            fail "V-7-1 current sshd -T -C user=tunnel differs from pre-install baseline"
        fi
    else
        fail "V-7-1 sshd -T -C user=tunnel failed"
    fi
    rm -f -- "$tunnel_now"
else
    fail "V-7-1 missing pre-install sshd -T -C user=tunnel baseline"
fi

# 5) Reload kept ssh main PID and service active.
if [[ -n "$BACKUP_DIR" && -f "$BACKUP_DIR/ssh-mainpid.before" && -f "$BACKUP_DIR/ssh-mainpid.after" ]]; then
    pid_before="$(tr -d '[:space:]' < "$BACKUP_DIR/ssh-mainpid.before")"
    pid_after="$(tr -d '[:space:]' < "$BACKUP_DIR/ssh-mainpid.after")"
    pid_now="$(systemctl show -p MainPID --value ssh 2>/dev/null || true)"
    if [[ "$pid_before" =~ ^[0-9]+$ && "$pid_before" == "$pid_after" && "$pid_now" == "$pid_after" && "$pid_after" != "0" ]]; then
        pass "V-7-1 ssh MainPID unchanged across reload (pid=$pid_after)"
    else
        fail "V-7-1 ssh MainPID mismatch (before=$pid_before after=$pid_after now=$pid_now)"
    fi
else
    fail "V-7-1 missing ssh-mainpid before/after snapshots"
fi
if systemctl is-active --quiet ssh 2>/dev/null; then
    pass "V-7-1 ssh service active"
else
    fail "V-7-1 ssh service not active"
fi

# 6) Port 22 listening.
if command -v ss >/dev/null 2>&1 && [[ -n "$(ss -ltnH '( sport = :22 )' 2>/dev/null | head -n1)" ]]; then
    pass "V-7-1 port 22 listening"
else
    fail "V-7-1 port 22 not listening"
fi

# 7) Mosquitto 1883 and 9001.
for port in 1883 9001; do
    if command -v ss >/dev/null 2>&1 && ss -ltnH "( sport = :$port )" 2>/dev/null | grep -Eq "(^|[[:space:]])127\\.0\\.0\\.1:$port([[:space:]]|$)"; then
        pass "V-7-1 mosquitto 127.0.0.1:$port listening"
    elif command -v ss >/dev/null 2>&1 && [[ -n "$(ss -ltnH "( sport = :$port )" 2>/dev/null | head -n1)" ]]; then
        fail "V-7-1 port $port listening but not on 127.0.0.1 (expected mosquitto loopback)"
    else
        fail "V-7-1 mosquitto port $port not listening"
    fi
done

# 8) WebUI /api/health.
if command -v curl >/dev/null 2>&1; then
    health_body="$(curl -fsS --max-time 5 "$WEBUI_HEALTH_URL" 2>/dev/null)"
    health_rc=$?
    if [[ $health_rc -eq 0 && "$health_body" == *'"ok"'* && "$health_body" == *'"version"'* ]]; then
        pass "V-7-1 WebUI /api/health 200 with ok+version ($WEBUI_HEALTH_URL)"
    else
        fail "V-7-1 WebUI /api/health failed (rc=$health_rc url=$WEBUI_HEALTH_URL)"
    fi
else
    fail "V-7-1 curl missing, cannot check WebUI /api/health"
fi

# 9) wake lease record alive: iterate all candidates; any valid lease with a
#    live pid passes (print which file was used).
lease_candidates=()
if [[ -n "$WAKE_LEASE_FILE" ]]; then
    lease_candidates+=("$WAKE_LEASE_FILE")
else
    for cand in /root/.mqtt-agent/*-wake-lease.json /data/mqtt-agent/*-wake-lease.json /data/webui-data/*-wake-lease.json; do
        if [[ -f "$cand" ]]; then lease_candidates+=("$cand"); fi
    done
fi
lease_ok=0
lease_detail=""
lease_errors=()
for lease_file in "${lease_candidates[@]}"; do
    if [[ ! -f "$lease_file" ]]; then
        lease_errors+=("$lease_file (missing)")
        continue
    fi
    compact="$(tr -d ' \n\r\t' < "$lease_file" 2>/dev/null)"
    if [[ ! "$compact" =~ \"lease_id\":\"[0-9a-f]{32}\" ]]; then
        lease_errors+=("$lease_file (missing 32-hex lease_id)")
        continue
    fi
    lease_pid="$(printf '%s' "$compact" | sed -nE 's/.*"pid":([0-9]+).*/\1/p')"
    if [[ "$lease_pid" =~ ^[0-9]+$ ]] && kill -0 "$lease_pid" 2>/dev/null; then
        lease_ok=1
        lease_detail="$lease_file (pid=$lease_pid)"
        break
    fi
    lease_errors+=("$lease_file (pid missing/dead: ${lease_pid:-none})")
done
if [[ $lease_ok == 1 ]]; then
    pass "V-7-1 wake lease valid and pid alive ($lease_detail)"
elif (( ${#lease_candidates[@]} == 0 )); then
    fail "V-7-1 wake lease file not found (use --wake-lease-file or REVSSH_WAKE_LEASE_FILE)"
else
    fail "V-7-1 no valid wake lease among: ${lease_errors[*]}"
fi

# 10) ufw status active + unchanged vs backup snapshot if present.
if command -v ufw >/dev/null 2>&1; then
    ufw_cur="$(ufw status 2>&1)"
    ufw_rc=$?
    if [[ $ufw_rc -eq 0 && "$ufw_cur" == *"Status: active"* ]]; then
        if [[ -n "$BACKUP_DIR" && -f "$BACKUP_DIR/ufw-status.before" ]]; then
            ufw_before="$(cat "$BACKUP_DIR/ufw-status.before" 2>/dev/null)"
            if [[ "$ufw_cur" == "$ufw_before" ]]; then
                pass "V-7-1 ufw status active and unchanged"
            else
                fail "V-7-1 ufw status changed since backup"
            fi
        else
            pass "V-7-1 ufw status active"
        fi
    else
        fail "V-7-1 ufw status not active or command failed (rc=$ufw_rc)"
    fi
else
    fail "V-7-1 ufw command missing"
fi

# 11) Docker running containers zero regression.
if command -v docker >/dev/null 2>&1; then
    docker_cur="$(docker ps --format '{{.Names}}' 2>/dev/null | sort)"
    docker_rc=$?
    if [[ $docker_rc -eq 0 && -n "$docker_cur" ]]; then
        if [[ -n "$BACKUP_DIR" && -f "$BACKUP_DIR/docker-containers.before" ]]; then
            docker_before="$(sort "$BACKUP_DIR/docker-containers.before" 2>/dev/null)"
            if [[ "$docker_cur" == "$docker_before" ]]; then
                pass "V-7-1 running Docker containers unchanged ($(printf '%s\n' "$docker_cur" | wc -l | tr -d ' '))"
            else
                fail "V-7-1 running Docker container set changed since backup"
            fi
        else
            pass "V-7-1 running Docker containers present"
        fi
    else
        fail "V-7-1 docker ps failed or returned no running containers (rc=$docker_rc)"
    fi
else
    fail "V-7-1 docker command missing"
fi

# 12) 2222 listeners are only 127.0.1.N:2222 (none is allowed).
if command -v ss >/dev/null 2>&1; then
    ss2222="$(ss -ltnH '( sport = :2222 )' 2>/dev/null)"
    bad2222=0
    n2222=0
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        n2222=$((n2222 + 1))
        addr="$(awk '{print $4}' <<< "$line")"
        if [[ ! "$addr" =~ ^127\.0\.1\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4]):2222$ ]]; then
            bad2222=1
            printf '        bad 2222 listener: %s\n' "$addr"
        fi
    done <<< "$ss2222"
    if [[ $bad2222 -eq 0 ]]; then
        pass "V-7-1 2222 listeners all in 127.0.1.1..254:2222 ($n2222 listener(s))"
    else
        fail "V-7-1 found disallowed 2222 listener address"
    fi
else
    fail "V-7-1 ss command missing, cannot check 2222 scope"
fi

# 13) Global tcpkeepalive yes (must not be a Match directive).
if command -v sshd >/dev/null 2>&1 && global_sshd_dump="$(sshd -T 2>/dev/null)" && grep -qiE '^tcpkeepalive[[:space:]]+yes$' <<< "$global_sshd_dump"; then
    pass "V-7-1 global tcpkeepalive yes"
else
    fail "V-7-1 global tcpkeepalive yes not found"
fi

# 14) Deployed tunnel-r.conf matches repo template and effective directives.
if [[ -f "$CONF_DST" ]] && cmp -s "$CONF_SRC" "$CONF_DST"; then
    pass "V-7-1 deployed tunnel-r.conf matches repo template"
else
    fail "V-7-1 deployed tunnel-r.conf missing or differs from template"
fi
if command -v sshd >/dev/null 2>&1 && tunnelr_dump="$(sshd -T -C user=tunnel-r 2>/dev/null)"; then
    eff_bad=0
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
        if ! grep -qiE "$pat" <<< "$tunnelr_dump"; then
            eff_bad=1
            printf '        missing effective directive pattern: %s\n' "$pat"
        fi
    done
    if [[ $eff_bad -eq 0 ]]; then
        pass "V-7-1 sshd -T -C user=tunnel-r effective directives complete"
    else
        fail "V-7-1 sshd -T -C user=tunnel-r missing directives"
    fi
else
    fail "V-7-1 sshd -T -C user=tunnel-r failed"
fi

printf '=== V-7-3 syntax-error gate / rollback readiness ===\n'

# 15) install.sh / rollback.sh static syntax check.
if bash -n "$ROLLBACK_SCRIPT" 2>/dev/null && bash -n "$INSTALL_SCRIPT" 2>/dev/null; then
    pass "V-7-3 install.sh/rollback.sh bash -n"
else
    fail "V-7-3 install.sh/rollback.sh syntax error"
fi

# 16) Isolated syntax-error injection: valid baseline passes, broken fails via
#     install.sh --validate-config-only (stub systemctl tracks reload attempts).
SMOKE_TMP="$(mktemp -d)"
mkdir -p "$SMOKE_TMP/sshd_config.d" "$SMOKE_TMP/bin"
{
    printf 'Include %s/sshd_config.d/*.conf\n' "$SMOKE_TMP"
    for k in /etc/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_ecdsa_key /etc/ssh/ssh_host_rsa_key; do
        if [[ -f "$k" ]]; then printf 'HostKey %s\n' "$k"; fi
    done
    printf 'PidFile %s/sshd.pid\n' "$SMOKE_TMP"
} > "$SMOKE_TMP/sshd_config"
cp "$CONF_SRC" "$SMOKE_TMP/sshd_config.d/tunnel-r.conf"

marker="$SMOKE_TMP/systemctl.called"
cat > "$SMOKE_TMP/bin/systemctl" <<EOF
#!/usr/bin/env bash
echo "called" >> "$marker"
exit 0
EOF
chmod 0755 "$SMOKE_TMP/bin/systemctl"

pid_prod_before="$(systemctl show -p MainPID --value ssh 2>/dev/null || true)"
if PATH="$SMOKE_TMP/bin:$PATH" bash "$INSTALL_SCRIPT" --validate-config-only "$SMOKE_TMP/sshd_config" >/dev/null 2>&1; then
    pass "V-7-3 isolated valid config baseline passes sshd -t"
else
    fail "V-7-3 isolated valid config baseline failed sshd -t"
fi

printf '\nRevsshSmokeInvalidDirective yes\n' >> "$SMOKE_TMP/sshd_config.d/tunnel-r.conf"
if PATH="$SMOKE_TMP/bin:$PATH" bash "$INSTALL_SCRIPT" --validate-config-only "$SMOKE_TMP/sshd_config" >/dev/null 2>&1; then
    fail "V-7-3 broken isolated config was accepted by sshd -t"
else
    pass "V-7-3 broken isolated config rejected by sshd -t (nonzero)"
fi
# 17) Negative path must not invoke systemctl/reload; production ssh MainPID unchanged.
if [[ -e "$marker" ]]; then
    fail "V-7-3 systemctl was invoked during validate-only negative test"
else
    pass "V-7-3 systemctl/reload not invoked on syntax-error path"
fi

pid_prod_after="$(systemctl show -p MainPID --value ssh 2>/dev/null || true)"
if [[ -n "$pid_prod_before" && "$pid_prod_before" == "$pid_prod_after" ]]; then
    pass "V-7-3 production ssh MainPID unchanged during isolated negative test"
else
    fail "V-7-3 production ssh MainPID changed during isolated negative test"
fi

printf '\n=== V-5-2 binary identity + low-privilege read-only gate smoke (v0.2.0) ===\n'

REVSSH_BIN="/usr/local/bin/revssh"
REVSSH_SHELL="/usr/local/libexec/revssh-shell"
REGISTRY_LOCK="/var/lib/revssh/registry.lock"

# 18) Installed binary is the SERVER build and the restricted-shell link targets it.
bin_identity_ok=0
bin_identity_detail=""
if [[ ! -x "$REVSSH_BIN" ]]; then
    bin_identity_detail="$REVSSH_BIN missing or not executable"
elif command -v go >/dev/null 2>&1; then
    bin_build_path="$(go version -m "$REVSSH_BIN" 2>/dev/null | awk -F'\t' '$2 == "path" { v = $3; gsub(/[[:space:]]/, "", v); print v; exit }')"
    bin_identity_detail="buildinfo path='$bin_build_path'"
    [[ "$bin_build_path" == "revssh/cmd/revssh" ]] && bin_identity_ok=1
else
    n_server="$(grep -a -c -F 'revssh/internal/server' "$REVSSH_BIN" 2>/dev/null || true)"
    n_client="$(grep -a -c -F 'revssh/cmd/revssh-client' "$REVSSH_BIN" 2>/dev/null || true)"
    n_marker="$(grep -a -c -F $'path\trevssh/cmd/revssh' "$REVSSH_BIN" 2>/dev/null || true)"
    bin_identity_detail="server-pkg=$n_server client-path=$n_client buildinfo=$n_marker (no go toolchain)"
    [[ "$n_server" -ge 1 && "$n_client" -eq 0 && "$n_marker" -ge 1 ]] && bin_identity_ok=1
fi
if [[ $bin_identity_ok == 1 && -L "$REVSSH_SHELL" && "$(readlink -f "$REVSSH_SHELL" 2>/dev/null)" == "$REVSSH_BIN" ]]; then
    pass "V-5-2 $REVSSH_BIN is the server build ($bin_identity_detail) and revssh-shell -> $REVSSH_BIN"
else
    fail "V-5-2 installed binary identity / shell link wrong ($bin_identity_detail; link=$(readlink -f "$REVSSH_SHELL" 2>/dev/null || echo none))"
fi

# 19) Previous-binary backup taken by the upgrade is intact (when one was taken).
if [[ -n "$BACKUP_DIR" && -f "$BACKUP_DIR/revssh.bin.before" ]]; then
    bak_want="$(tr -d '[:space:]' < "$BACKUP_DIR/revssh.bin.before.sha256" 2>/dev/null || true)"
    bak_have="$(sha256sum "$BACKUP_DIR/revssh.bin.before" 2>/dev/null | awk '{print $1}')"
    if [[ "$bak_want" =~ ^[0-9a-f]{64}$ && "$bak_want" == "$bak_have" ]]; then
        pass "V-5-2 previous binary backup intact ($BACKUP_DIR/revssh.bin.before, sha256 $bak_have)"
    else
        fail "V-5-2 previous binary backup checksum mismatch (want=$bak_want have=$bak_have)"
    fi
else
    pass "V-5-2 no previous-binary backup recorded (fresh install or binary kept); nothing to verify"
fi

# 20) AKC as revssh-auth with a fresh random (never approved) key: exit 0, empty output.
if command -v runuser >/dev/null 2>&1 && id revssh-auth >/dev/null 2>&1 && command -v ssh-keygen >/dev/null 2>&1; then
    probe_dir="$SMOKE_TMP/akc-probe"
    mkdir -p "$probe_dir" && chmod 0700 "$probe_dir"
    if ssh-keygen -q -t ed25519 -N '' -C revssh-smoke-probe -f "$probe_dir/key" >/dev/null 2>&1; then
        probe_b64="$(awk '{print $2}' "$probe_dir/key.pub")"
        probe_fp="$(ssh-keygen -lf "$probe_dir/key.pub" 2>/dev/null | awk '{print $2}')"
        akc_out="$(runuser -u revssh-auth -- "$REVSSH_BIN" akc tunnel-r "$probe_fp" ssh-ed25519 "$probe_b64" 2>"$SMOKE_TMP/akc.err")"
        akc_rc=$?
        if [[ $akc_rc -eq 0 && -z "$akc_out" && -n "$probe_fp" ]]; then
            pass "V-5-2 AKC as revssh-auth, unapproved random key: exit 0 with empty output (fail-closed auth)"
        else
            fail "V-5-2 AKC as revssh-auth, unapproved random key: rc=$akc_rc out='$akc_out' err='$(head -c 200 "$SMOKE_TMP/akc.err" 2>/dev/null)'"
        fi
        # The throwaway private key never leaves this script's private tmp dir.
        if command -v shred >/dev/null 2>&1; then shred -u "$probe_dir/key" 2>/dev/null || rm -f "$probe_dir/key"; else rm -f "$probe_dir/key"; fi
    else
        fail "V-5-2 ssh-keygen could not create the throwaway AKC probe key"
    fi
else
    fail "V-5-2 runuser / revssh-auth / ssh-keygen unavailable for the low-privilege AKC probe"
fi

# 21) AKC as revssh-auth for every approved device: the exact permitlisten line (read-only,
#     never touches the registry). Positive control for check 20.
dev_json="$("$REVSSH_BIN" ls --json 2>"$SMOKE_TMP/ls.err")"
ls_rc=$?
if [[ $ls_rc -ne 0 ]]; then
    fail "V-5-2 revssh ls --json failed (rc=$ls_rc): $(head -c 200 "$SMOKE_TMP/ls.err" 2>/dev/null)"
else
    dev_fps="$(grep -oE '"fingerprint": ?"[^"]+"' <<< "$dev_json" | sed -E 's/^"fingerprint": ?"([^"]+)"$/\1/')"
    dev_pubs="$(grep -oE '"pubkey": ?"[^"]+"' <<< "$dev_json" | sed -E 's/^"pubkey": ?"([^"]+)"$/\1/')"
    dev_slots="$(grep -oE '"slot": ?"[^"]+"' <<< "$dev_json" | sed -E 's/^"slot": ?"([^"]+)"$/\1/')"
    n_dev="$(grep -c . <<< "$dev_fps")"
    if [[ "$n_dev" -eq 0 ]]; then
        pass "V-5-2 no approved devices registered; AKC positive control vacuous (read-only)"
    elif [[ "$(grep -c . <<< "$dev_pubs")" -ne "$n_dev" || "$(grep -c . <<< "$dev_slots")" -ne "$n_dev" ]]; then
        fail "V-5-2 could not pair fingerprint/pubkey/slot from revssh ls --json"
    else
        akc_pos_bad=0
        akc_pos_n=0
        while read -r fp pub slot; do
            [[ -z "$fp" ]] && continue
            akc_pos_n=$((akc_pos_n + 1))
            want="restrict,port-forwarding,permitlisten=\"$slot:2222\",command=\"revssh-gate get-slot $slot:2222\" ssh-ed25519 $pub"
            got="$(runuser -u revssh-auth -- "$REVSSH_BIN" akc tunnel-r "$fp" ssh-ed25519 "$pub" 2>/dev/null)"
            got_rc=$?
            if [[ $got_rc -ne 0 || "$got" != "$want" ]]; then
                akc_pos_bad=$((akc_pos_bad + 1))
                printf '        AKC mismatch for slot %s: rc=%s got=%s\n' "$slot" "$got_rc" "${got:0:80}"
            fi
        done < <(paste -d ' ' <(printf '%s\n' "$dev_fps") <(printf '%s\n' "$dev_pubs") <(printf '%s\n' "$dev_slots"))
        if [[ $akc_pos_bad -eq 0 ]]; then
            pass "V-5-2 AKC as revssh-auth returns the exact permitlisten line for $akc_pos_n approved device(s)"
        else
            fail "V-5-2 AKC positive control mismatched for $akc_pos_bad of $akc_pos_n approved device(s)"
        fi
    fi
fi

# 22) Restricted shell as tunnel-r: an arbitrary command is denied with the exact stderr;
#     the static get-slot forced command still answers (it reads no files).
if command -v runuser >/dev/null 2>&1 && id tunnel-r >/dev/null 2>&1 && [[ -x "$REVSSH_SHELL" ]]; then
    sh_out="$(runuser -u tunnel-r -- env SSH_ORIGINAL_COMMAND=id "$REVSSH_SHELL" -c id 2>"$SMOKE_TMP/shell.err")"
    sh_rc=$?
    sh_err="$(cat "$SMOKE_TMP/shell.err" 2>/dev/null)"
    if [[ $sh_rc -ne 0 && -z "$sh_out" && "$sh_err" == *"revssh-shell: command denied"* ]]; then
        pass "V-5-2 revssh-shell as tunnel-r denies 'id' (rc=$sh_rc, stderr contains revssh-shell: command denied)"
    else
        fail "V-5-2 revssh-shell as tunnel-r did not deny 'id' (rc=$sh_rc out='$sh_out' err='$sh_err')"
    fi
    gs_out="$(runuser -u tunnel-r -- env SSH_ORIGINAL_COMMAND=get-slot "$REVSSH_SHELL" -c "revssh-gate get-slot 127.0.1.1:2222" 2>"$SMOKE_TMP/shell2.err")"
    gs_rc=$?
    if [[ $gs_rc -eq 0 && "$gs_out" == "127.0.1.1:2222" ]]; then
        pass "V-5-2 revssh-shell as tunnel-r answers the static get-slot forced command (positive control)"
    else
        fail "V-5-2 revssh-shell get-slot positive control failed (rc=$gs_rc out='$gs_out')"
    fi
else
    fail "V-5-2 runuser / tunnel-r / revssh-shell unavailable for the restricted-shell probe"
fi

# 23) Legacy second-level client subcommand on the server binary: ExitUsage(2) + migration hint.
mig_out="$("$REVSSH_BIN" client 2>"$SMOKE_TMP/mig.err")"
mig_rc=$?
mig_err="$(cat "$SMOKE_TMP/mig.err" 2>/dev/null)"
if [[ $mig_rc -eq 2 && -z "$mig_out" && "$mig_err" == *"revssh-client"* ]]; then
    pass "V-5-2 legacy 'revssh client' returns ExitUsage(2) with the revssh-client migration hint"
else
    fail "V-5-2 legacy 'revssh client' rc=$mig_rc out='$mig_out' err='$mig_err'"
fi

# 24) registry.lock inode unchanged since the install snapshot (the lock is never recreated).
lock_now="absent"
[[ -e "$REGISTRY_LOCK" ]] && lock_now="$(stat -c '%i' "$REGISTRY_LOCK" 2>/dev/null || echo unknown)"
if [[ -n "$BACKUP_DIR" && -f "$BACKUP_DIR/registry.lock.inode.before" ]]; then
    lock_before="$(tr -d '[:space:]' < "$BACKUP_DIR/registry.lock.inode.before")"
    if [[ "$lock_before" == "absent" || "$lock_before" == "$lock_now" ]]; then
        pass "V-5-2 registry.lock inode unchanged across install (before=$lock_before now=$lock_now)"
    else
        fail "V-5-2 registry.lock inode changed across install (before=$lock_before now=$lock_now)"
    fi
else
    fail "V-5-2 missing registry.lock.inode.before in ${BACKUP_DIR:-<none>} (backup not produced by the v0.2.0 install.sh?)"
fi

printf '\n=== Summary: PASS=%d FAIL=%d ===\n' "$PASS" "$FAIL"
if [[ $FAIL -gt 0 ]]; then
    printf 'Failed items:\n'
    for n in "${FAILED_NAMES[@]}"; do printf '  - %s\n' "$n"; done
    exit 1
fi
exit 0
