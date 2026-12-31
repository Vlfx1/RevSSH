#!/usr/bin/env bash
# RevSSH cloud-side idempotent installer (spec v2 §3.0, §T3; v0.2.0 upgrade hardening).
# Deploys the tunnel-r sshd drop-in, accounts, directories and the server binary,
# validates with sshd -t / sshd -T before reload, and reloads (never restarts) ssh.
#
# v0.2.0 binary handling (spec v1.1 §三 T2):
#   * the source binary must prove it is the SERVER build (Go buildinfo path is
#     exactly revssh/cmd/revssh); a revssh-client build is refused before anything
#     is touched, so a wrong upload can never paralyze every tunnel;
#   * the binary must also match the host architecture (go version -m GOARCH, or
#     ELF e_machine without a Go toolchain), so an arm64 build cannot be installed
#     on an x86_64 host;
#   * an existing /usr/local/bin/revssh is backed up (cp -a + sha256) before an
#     atomic same-directory rename replaces it;
#   * any failure after mutations begin (including registry.lock inode drift and a
#     failed post-reload is-active check) rolls back tunnel-r.conf AND the binary
#     atomically, preserving the original owner and permissions;
#   * an existing /var/lib/revssh/registry.lock keeps its inode (never recreated).
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CONF_SRC="$SCRIPT_DIR/tunnel-r.conf"

CONF_DST="/etc/ssh/sshd_config.d/tunnel-r.conf"
MAIN_SSHD_CONFIG="/etc/ssh/sshd_config"
BIN_PATH="/usr/local/bin/revssh"
SHELL_LINK="/usr/local/libexec/revssh-shell"
BACKUP_ROOT="/var/backups/revssh"
ROOT_SSH_CONFIG="/root/.ssh/config"
ROOT_SSH_CONFIG_D="/root/.ssh/config.d"
ROOT_SSH_INCLUDE_LINE="Include ~/.ssh/config.d/revssh.conf"

CONFIG_DIR="/etc/revssh"
CONFIG_FILE="/etc/revssh/config.json"
REGISTRY_DIR="/var/lib/revssh"
REGISTRY_FILE="/var/lib/revssh/registry.json"
REGISTRY_BAK="/var/lib/revssh/registry.json.bak"
REGISTRY_LOCK="/var/lib/revssh/registry.lock"
BLACKLIST_FILE="/var/lib/revssh/blacklist_fps.txt"
SPOOL_PARENT="/var/spool/revssh"
PENDING_DIR="/var/spool/revssh/pending"

DRY_RUN=0
SKIP_SSH_INCLUDE=0
BINARY_SRC=""
VALIDATE_ONLY=""
SNAP_BEFORE=""
SNAP_AFTER=""
TMP_CONF=""
TMP_ROOT_CFG=""
BIN_TMP=""
BIN_BACKUP=""
BIN_HAD_BACKUP=0
BIN_INSTALLED=0
CONF_DEPLOYED=0
ROLLBACK_ARMED=0
ROLLBACK_DONE=0
RELOAD_ATTEMPTED=0
REGLOCK_INODE_BEFORE="absent"
REGLOCK_INODE_AFTER="absent"

log()  { printf '[revssh-install] %s\n' "$*"; }
warn() { printf '[revssh-install][WARN] %s\n' "$*" >&2; }

# Rolls back every mutation performed so far (tunnel-r.conf and/or binary).
# Idempotent; only runs on a terminal failure path (die or the ERR trap).
rollback_mutation() {
    if [[ "$ROLLBACK_DONE" == 1 ]]; then return 0; fi
    ROLLBACK_DONE=1
    # Terminal path: no further ERR traps while rolling back.
    trap - ERR
    set +e
    restore_conf
    if [[ "$RELOAD_ATTEMPTED" == 1 ]]; then
        # The failed run already touched reload/start: make the restored old
        # config effective again (spec section 7 rollback semantics), best-effort.
        log "reload was attempted during this run: re-applying restored configuration (systemctl reload ssh, fallback start ssh)"
        systemctl reload ssh || systemctl start ssh || warn "failed to reload/start ssh after rollback; ssh may still be running the failed configuration; check 'systemctl status ssh' manually"
    fi
    set -e
    return 0
}

die() {
    if [[ "$ROLLBACK_ARMED" == 1 && "$ROLLBACK_DONE" == 0 ]]; then
        rollback_mutation
    fi
    printf '[revssh-install][ERROR] %s\n' "$*" >&2
    exit 1
}

# Any unexpected command failure after mutations began (set -e / set -E) must
# not leave a half-applied state: roll back before exiting. A subshell (multi-
# command child) must never trigger rollback in place of its parent.
on_err() {
    local rc=$?
    [[ ${BASH_SUBSHELL:-0} -eq 0 ]] || exit "$rc"
    if [[ "$ROLLBACK_ARMED" == 1 && "$ROLLBACK_DONE" == 0 ]]; then
        warn "unexpected command failure (exit $rc) after changes began; rolling back configuration and binary"
        rollback_mutation
    fi
    exit "$rc"
}
trap on_err ERR

cleanup() {
    if [[ -n "$SNAP_BEFORE" ]]; then rm -f -- "$SNAP_BEFORE"; fi
    if [[ -n "$SNAP_AFTER" ]]; then rm -f -- "$SNAP_AFTER"; fi
    if [[ -n "$TMP_CONF" ]]; then rm -f -- "$TMP_CONF"; fi
    if [[ -n "$TMP_ROOT_CFG" ]]; then rm -f -- "$TMP_ROOT_CFG"; fi
    if [[ -n "$BIN_TMP" ]]; then rm -f -- "$BIN_TMP"; fi
    return 0
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage:
  install.sh [--dry-run] [--binary PATH] [--skip-ssh-include]
  install.sh --validate-config-only <sshd_config_file>
  install.sh --help

Options:
  --dry-run                  Check prerequisites and print actions; change nothing.
  --binary PATH              Install PATH as /usr/local/bin/revssh, always replacing
                             an existing binary. PATH must be the SERVER build and is
                             verified first (a revssh-client build is refused).
                             If omitted: keep an existing /usr/local/bin/revssh (a
                             notice is printed), else try ../dist/revssh-linux-amd64.
  --skip-ssh-include         Do not prepend Include to /root/.ssh/config.
  --validate-config-only F   Run `sshd -t -f F` only (isolated, no reload);
                             used by deploy_smoke.sh negative-anchor checks.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --binary)
            [[ $# -ge 2 ]] || die "--binary requires a path"
            BINARY_SRC="$2"; shift 2 ;;
        --binary=*) BINARY_SRC="${1#*=}"; shift ;;
        --skip-ssh-include) SKIP_SSH_INCLUDE=1; shift ;;
        --validate-config-only)
            [[ $# -ge 2 ]] || die "--validate-config-only requires a config path"
            VALIDATE_ONLY="$2"; shift 2 ;;
        --validate-config-only=*) VALIDATE_ONLY="${1#*=}"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1 (use --help)" ;;
    esac
done

# Isolated validation mode: never touches production config or systemctl.
if [[ -n "$VALIDATE_ONLY" ]]; then
    command -v sshd >/dev/null 2>&1 || die "sshd not found"
    [[ -f "$VALIDATE_ONLY" ]] || die "config file not found: $VALIDATE_ONLY"
    log "validating isolated config with sshd -t -f $VALIDATE_ONLY"
    sshd -t -f "$VALIDATE_ONLY"
    log "isolated config OK"
    exit 0
fi

[[ $EUID -eq 0 ]] || die "must run as root"
command -v sshd >/dev/null 2>&1 || die "sshd not found"
command -v systemctl >/dev/null 2>&1 || die "systemctl not found"
command -v ss >/dev/null 2>&1 || die "ss not found"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum not found"
[[ -d /etc/ssh/sshd_config.d ]] || die "/etc/ssh/sshd_config.d does not exist"
[[ -f "$MAIN_SSHD_CONFIG" ]] || die "$MAIN_SSHD_CONFIG not found"
[[ -f "$CONF_SRC" ]] || die "source config not found: $CONF_SRC"
if LC_ALL=C grep -q $'\r' "$CONF_SRC"; then
    die "$CONF_SRC contains CR characters; LF-only required"
fi

# Go buildinfo "path" of a binary. `go version -m` prints tab-separated lines such
# as "<TAB>path<TAB>revssh/cmd/revssh"; prints nothing when go is unavailable.
buildinfo_path() {
    command -v go >/dev/null 2>&1 || return 1
    go version -m "$1" 2>/dev/null | awk -F'\t' '$2 == "path" { v = $3; gsub(/[[:space:]]/, "", v); print v; exit }'
}

# One build setting from `go version -m` (e.g. GOOS, GOARCH).
buildinfo_setting() {
    command -v go >/dev/null 2>&1 || return 1
    go version -m "$1" 2>/dev/null | awk -F'\t' -v k="$2" '$2 == "build" && index($3, k "=") == 1 { v = substr($3, length(k) + 2); gsub(/[[:space:]]/, "", v); print v; exit }'
}

# Host architecture mapped to the Go GOARCH name and to the little-endian ELF
# e_machine bytes at offset 18 (x86_64 = 0x3e 0x00, aarch64 = 0xb7 0x00).
host_goarch() {
    case "$(uname -m)" in
        x86_64|amd64) echo amd64 ;;
        aarch64|arm64) echo arm64 ;;
        *) echo "" ;;
    esac
}

host_elf_machine() {
    case "$(uname -m)" in
        x86_64|amd64) echo 3e00 ;;
        aarch64|arm64) echo b700 ;;
        *) echo "" ;;
    esac
}

# Refuse a binary built for another OS/architecture than this host: an arm64
# server binary on an x86_64 host (or vice versa) would fail at exec time and
# break AuthorizedKeysCommand / the restricted shell for every device.
verify_server_arch() {
    local bin="$1" host_name host_go host_elf got_go got_os magic machine
    host_name="$(uname -m)"
    host_go="$(host_goarch)"
    host_elf="$(host_elf_machine)"
    if [[ -z "$host_go" ]]; then
        die "architecture check failed: unsupported host architecture '$host_name'; cannot verify server binary target; refusing to install"
    fi
    if command -v go >/dev/null 2>&1; then
        got_go="$(buildinfo_setting "$bin" GOARCH)" || got_go=""
        got_os="$(buildinfo_setting "$bin" GOOS)" || got_os=""
        if [[ "$got_go" != "$host_go" ]]; then
            die "architecture check failed: $bin is GOARCH=${got_go:-<none>} but host '$host_name' requires GOARCH=$host_go (e.g. an arm64 build on an x86_64 host); refusing to install"
        fi
        if [[ "$got_os" != "linux" ]]; then
            die "architecture check failed: $bin is GOOS=${got_os:-<none>} but expected GOOS=linux; refusing to install"
        fi
        log "binary target OK: $bin is GOOS=linux GOARCH=$got_go (matches host $host_name)"
        return 0
    fi
    command -v od >/dev/null 2>&1 || die "od not found and no Go toolchain: cannot verify server binary architecture; refusing to install"
    magic="$(od -An -tx1 -N4 "$bin" 2>/dev/null | tr -d ' \n')"
    if [[ "$magic" != "7f454c46" ]]; then
        die "architecture check failed: $bin is not an ELF executable (magic '${magic:-<empty>}'); refusing to install"
    fi
    machine="$(od -An -tx1 -j18 -N2 "$bin" 2>/dev/null | tr -d ' \n')"
    if [[ "$machine" != "$host_elf" ]]; then
        die "architecture check failed: $bin ELF e_machine=0x${machine:-??} but host '$host_name' requires 0x$host_elf (e.g. an arm64 build on an x86_64 host); refusing to install"
    fi
    log "binary target OK: $bin ELF e_machine=0x$machine (matches host $host_name; no Go toolchain on host)"
}

# Refuse anything that is not the revssh SERVER build for this host. With a Go
# toolchain the buildinfo path must be exactly revssh/cmd/revssh (tab-delimited,
# so the client's revssh/cmd/revssh-client can never match) and GOOS/GOARCH must
# match the host. Without Go, fall back to the plain-text buildinfo/pclntab bytes
# every Go binary carries even when stripped (server package path present, client
# main path absent, server buildinfo path marker present) plus the ELF e_machine
# check against the host architecture.
verify_server_binary() {
    local bin="$1" got_path="" n_server=0 n_client=0 n_marker=0
    if command -v go >/dev/null 2>&1; then
        got_path="$(buildinfo_path "$bin")" || got_path=""
        if [[ -z "$got_path" ]]; then
            die "binary identity check failed: $bin carries no Go buildinfo path (not a Go binary or buildinfo stripped); refusing to install"
        fi
        if [[ "$got_path" != "revssh/cmd/revssh" ]]; then
            die "binary identity check failed: $bin is build '$got_path' (expected exactly revssh/cmd/revssh); refusing to install: revssh-client builds must never be installed as the server"
        fi
        verify_server_arch "$bin"
        log "binary identity OK: $bin buildinfo path=$got_path (server build)"
        return 0
    fi
    n_server="$(grep -a -c -F 'revssh/internal/server' "$bin" || true)"
    n_client="$(grep -a -c -F 'revssh/cmd/revssh-client' "$bin" || true)"
    n_marker="$(grep -a -c -F $'path\trevssh/cmd/revssh' "$bin" || true)"
    if [[ "$n_server" -lt 1 || "$n_client" -ne 0 || "$n_marker" -lt 1 ]]; then
        die "binary identity check failed (no Go toolchain; byte markers: server-pkg=$n_server client-path=$n_client buildinfo=$n_marker) for $bin; refusing to install"
    fi
    verify_server_arch "$bin"
    log "binary identity OK: $bin carries server package + buildinfo markers and no client path (no Go toolchain on host)"
}

# Optional integrity: when a SHA256SUMS sits next to the binary, its entry must match.
verify_binary_checksum() {
    local bin="$1" sums want have
    sums="$(dirname -- "$bin")/SHA256SUMS"
    if [[ ! -f "$sums" ]]; then
        log "no SHA256SUMS next to $(basename -- "$bin"); skipping checksum cross-check"
        return 0
    fi
    # Portable across mawk/gawk (no {64} interval); tolerates the optional binary-mode "*".
    want="$(awk -v f="$(basename -- "$bin")" 'length($1) == 64 && $1 ~ /^[0-9a-f]+$/ && ($2 == f || $2 == "*" f) { print $1; exit }' "$sums")"
    [[ "$want" =~ ^[0-9a-f]{64}$ ]] || die "SHA256SUMS has no valid entry for $(basename -- "$bin")"
    have="$(sha256sum "$bin" | awk '{print $1}')"
    [[ "$want" == "$have" ]] || die "binary checksum mismatch vs SHA256SUMS (expected $want, got $have) for $bin"
    log "binary checksum matches SHA256SUMS ($have)"
}

# Inode of registry.lock ("absent" when the lock does not exist yet).
registry_lock_inode() {
    if [[ -e "$REGISTRY_LOCK" ]]; then
        stat -c '%i' "$REGISTRY_LOCK" 2>/dev/null || echo "unknown"
    else
        echo "absent"
    fi
}

# Resolve binary source.
if [[ -z "$BINARY_SRC" ]]; then
    if [[ -x "$BIN_PATH" ]]; then
        BINARY_SRC=""
    elif [[ -x "$SCRIPT_DIR/../dist/revssh-linux-amd64" ]]; then
        BINARY_SRC="$SCRIPT_DIR/../dist/revssh-linux-amd64"
    else
        die "no revssh binary: pass --binary PATH or pre-install $BIN_PATH"
    fi
fi
if [[ -n "$BINARY_SRC" ]]; then
    [[ -f "$BINARY_SRC" ]] || die "binary not found: $BINARY_SRC"
    [[ -s "$BINARY_SRC" ]] || die "binary is empty: $BINARY_SRC"
    verify_server_binary "$BINARY_SRC"
    verify_binary_checksum "$BINARY_SRC"
else
    log "notice: $BIN_PATH already exists and --binary was not given; keeping the existing binary (pass --binary PATH to upgrade)"
fi

# Read-only preflight: the existing sshd config must already be healthy.
log "preflight: sshd -t on current config"
sshd -t || die "preflight sshd -t failed; refusing to modify anything"
systemctl is-active --quiet ssh || die "ssh service is not active"
[[ -n "$(ss -ltnH '( sport = :22 )' | head -n1)" ]] || die "port 22 is not listening"

SNAP_BEFORE="$(mktemp)"
sshd -T -C user=tunnel > "$SNAP_BEFORE" || die "preflight sshd -T -C user=tunnel failed"
MAIN_SHA_BEFORE="$(sha256sum "$MAIN_SSHD_CONFIG" | awk '{print $1}')"
MAIN_PID_BEFORE="$(systemctl show -p MainPID --value ssh 2>/dev/null || true)"
[[ "$MAIN_PID_BEFORE" =~ ^[0-9]+$ ]] || die "cannot read ssh MainPID"
REGLOCK_INODE_BEFORE="$(registry_lock_inode)"

if (( DRY_RUN )); then
    log "[dry-run] preflight passed; no changes will be made"
    log "[dry-run] would backup /etc/ssh/sshd_config, sshd_config.d and /root/.ssh/config"
    log "[dry-run] would create groups/users: revssh-read, tunnel-r, revssh-auth, tunnel-r"
    if [[ -n "$BINARY_SRC" ]]; then
        if [[ -e "$BIN_PATH" ]]; then
            log "[dry-run] would back up existing $BIN_PATH to $BACKUP_ROOT/install-<UTC>/revssh.bin.before (cp -a + sha256)"
        fi
        log "[dry-run] would install binary $BINARY_SRC -> $BIN_PATH (same-directory temp file + atomic rename)"
    else
        log "[dry-run] would keep existing $BIN_PATH"
    fi
    if [[ "$REGLOCK_INODE_BEFORE" == "absent" ]]; then
        log "[dry-run] registry.lock does not exist yet; it would be created once"
    else
        log "[dry-run] would preserve existing registry.lock inode ($REGLOCK_INODE_BEFORE)"
    fi
    log "[dry-run] would install symlink $SHELL_LINK -> $BIN_PATH"
    log "[dry-run] would ensure directories/files under /etc/revssh, /var/lib/revssh, /var/spool/revssh/pending"
    log "[dry-run] would deploy $CONF_SRC -> $CONF_DST (mode 0644 root:root)"
    log "[dry-run] would run sshd -t, sshd -T -C user=tunnel diff, sshd -T -C user=tunnel-r assertions"
    log "[dry-run] would run systemctl reload ssh (never restart)"
    if (( SKIP_SSH_INCLUDE )); then
        log "[dry-run] would skip /root/.ssh/config Include setup (--skip-ssh-include)"
    elif [[ -f "$ROOT_SSH_CONFIG" ]] && grep -Eq '^[[:space:]]*Include[[:space:]]+(~|/root)/\.ssh/config\.d/revssh\.conf([[:space:]]|$)' "$ROOT_SSH_CONFIG"; then
        log "[dry-run] Include already present in $ROOT_SSH_CONFIG"
    else
        log "[dry-run] would prepend '$ROOT_SSH_INCLUDE_LINE' to $ROOT_SSH_CONFIG"
    fi
    exit 0
fi

ensure_group() {
    local g="$1"
    if ! getent group "$g" >/dev/null 2>&1; then
        groupadd --system "$g"
        log "created group $g"
    fi
}

ensure_dir() {
    local p="$1" mode="$2" owner="$3"
    if [[ -L "$p" ]]; then die "refusing symlink directory: $p"; fi
    install -d -m "$mode" "$p"
    chown "$owner" "$p"
    chmod "$mode" "$p"
}

ensure_file_content() {
    local p="$1" content="$2" mode="$3" owner="$4"
    if [[ -L "$p" ]]; then die "refusing symlink file: $p"; fi
    if [[ ! -e "$p" ]]; then
        printf '%s\n' "$content" > "$p"
        log "created $p"
    fi
    chown "$owner" "$p"
    chmod "$mode" "$p"
}

ensure_file_empty() {
    local p="$1" mode="$2" owner="$3"
    if [[ -L "$p" ]]; then die "refusing symlink file: $p"; fi
    if [[ ! -e "$p" ]]; then
        : > "$p"
        log "created $p"
    fi
    chown "$owner" "$p"
    chmod "$mode" "$p"
}

# 1) Backup everything we may touch.
TS="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="$BACKUP_ROOT/install-$TS"
if [[ -e "$BACKUP_DIR" ]]; then BACKUP_DIR="${BACKUP_DIR}-$$"; fi
install -d -m 0700 "$BACKUP_ROOT"
install -d -m 0700 "$BACKUP_DIR"
log "backup directory: $BACKUP_DIR"

CONF_EXISTED=0
if [[ -f "$CONF_DST" ]]; then
    cp -a "$CONF_DST" "$BACKUP_DIR/tunnel-r.conf"
    CONF_EXISTED=1
fi
cp -a "$MAIN_SSHD_CONFIG" "$BACKUP_DIR/sshd_config"
cp -a /etc/ssh/sshd_config.d "$BACKUP_DIR/sshd_config.d"
if [[ -f "$ROOT_SSH_CONFIG" ]]; then
    cp -a "$ROOT_SSH_CONFIG" "$BACKUP_DIR/root.ssh.config"
fi
cp "$SNAP_BEFORE" "$BACKUP_DIR/sshd-T-user-tunnel.before"
printf '%s\n' "$MAIN_SHA_BEFORE" > "$BACKUP_DIR/sshd_config.sha256.before"
printf '%s\n' "$MAIN_PID_BEFORE" > "$BACKUP_DIR/ssh-mainpid.before"
if command -v ufw >/dev/null 2>&1; then
    ufw status > "$BACKUP_DIR/ufw-status.before" 2>&1 || true
fi
if command -v docker >/dev/null 2>&1; then
    docker ps --format '{{.Names}}' 2>/dev/null | sort > "$BACKUP_DIR/docker-containers.before" || true
fi
if [[ -n "$BINARY_SRC" && -e "$BIN_PATH" ]]; then
    # The binary is about to be replaced: keep a byte-identical, permission-identical copy.
    [[ -L "$BIN_PATH" ]] && die "refusing to upgrade through symlink $BIN_PATH"
    [[ -f "$BIN_PATH" ]] || die "$BIN_PATH exists but is not a regular file"
    BIN_BACKUP="$BACKUP_DIR/revssh.bin.before"
    cp -a "$BIN_PATH" "$BIN_BACKUP"
    sha256sum "$BIN_PATH" | awk '{print $1}' > "$BACKUP_DIR/revssh.bin.before.sha256"
    BIN_HAD_BACKUP=1
    log "backed up existing $BIN_PATH -> $BIN_BACKUP (sha256 $(cat "$BACKUP_DIR/revssh.bin.before.sha256"))"
fi

# Puts a previous binary back with the same atomic rename used for installation:
# cp -a to a same-directory temp file (preserving the backup's owner/permissions)
# followed by mv -f.
restore_binary() {
    if [[ "$BIN_INSTALLED" == 0 ]]; then return 0; fi
    if [[ "$BIN_HAD_BACKUP" == 1 ]]; then
        BIN_TMP="/usr/local/bin/.revssh.restore.$$"
        rm -f -- "$BIN_TMP"
        if cp -a "$BIN_BACKUP" "$BIN_TMP" && mv -f "$BIN_TMP" "$BIN_PATH"; then
            BIN_TMP=""
            log "restored previous $BIN_PATH from $BIN_BACKUP (atomic rename, original owner/permissions preserved)"
        else
            warn "failed to restore previous $BIN_PATH from $BIN_BACKUP"
            return 1
        fi
    else
        rm -f -- "$BIN_PATH" "$SHELL_LINK"
        log "removed newly installed $BIN_PATH and $SHELL_LINK (fresh-install rollback)"
    fi
    BIN_INSTALLED=0
    return 0
}

# Restores tunnel-r.conf atomically (same-directory temp file + mv -f, preserving
# the backup's owner/permissions) and then the previous binary.
restore_conf() {
    local rc=0
    if [[ "$CONF_DEPLOYED" == 1 ]]; then
        if [[ "$CONF_EXISTED" == 1 ]]; then
            TMP_CONF="/etc/ssh/sshd_config.d/.tunnel-r.conf.restore.$$"
            rm -f -- "$TMP_CONF"
            if cp -a "$BACKUP_DIR/tunnel-r.conf" "$TMP_CONF" && mv -f "$TMP_CONF" "$CONF_DST"; then
                TMP_CONF=""
                log "restored previous $CONF_DST (atomic rename, original owner/permissions preserved)"
            else
                warn "failed to restore previous $CONF_DST from $BACKUP_DIR/tunnel-r.conf"
                rc=1
            fi
        else
            rm -f "$CONF_DST"
            log "removed $CONF_DST (it did not exist before)"
        fi
        CONF_DEPLOYED=0
    fi
    if ! restore_binary; then rc=1; fi
    return $rc
}

# From here on every mutation is rolled back on failure (die or ERR trap).
ROLLBACK_ARMED=1

# 2) Directories, binary and restricted shell link.
ensure_dir /var/empty 0755 root:root
ensure_dir /usr/local/libexec 0755 root:root
ensure_dir /usr/local/bin 0755 root:root
if [[ -n "$BINARY_SRC" ]]; then
    [[ -L "$BIN_PATH" ]] && die "refusing to replace through symlink $BIN_PATH"
    # Same-directory temp file + rename: readers never observe a partial binary and
    # running instances keep their old inode.
    BIN_TMP="/usr/local/bin/.revssh.new.$$"
    rm -f -- "$BIN_TMP"
    install -o root -g root -m 0755 "$BINARY_SRC" "$BIN_TMP"
    if [[ "$(sha256sum "$BINARY_SRC" | awk '{print $1}')" != "$(sha256sum "$BIN_TMP" | awk '{print $1}')" ]]; then
        rm -f -- "$BIN_TMP"
        BIN_TMP=""
        die "binary copy checksum mismatch ($BINARY_SRC -> $BIN_TMP)"
    fi
    mv -f "$BIN_TMP" "$BIN_PATH"
    BIN_TMP=""
    BIN_INSTALLED=1
    log "installed binary $BINARY_SRC -> $BIN_PATH (atomic replace, sha256 $(sha256sum "$BIN_PATH" | awk '{print $1}'))"
fi
[[ -x "$BIN_PATH" ]] || die "$BIN_PATH is missing or not executable"
chown root:root "$BIN_PATH"
chmod 0755 "$BIN_PATH"
ln -sfn "$BIN_PATH" "$SHELL_LINK"
chown -h root:root "$SHELL_LINK"
[[ -L "$SHELL_LINK" && "$(readlink "$SHELL_LINK")" == "$BIN_PATH" ]] || die "failed to create $SHELL_LINK symlink"
log "ensured symlink $SHELL_LINK -> $BIN_PATH"

# 3) Accounts.
ensure_group revssh-read
ensure_group tunnel-r
if ! id revssh-auth >/dev/null 2>&1; then
    useradd --system --home-dir /var/empty --no-create-home \
        --shell /usr/sbin/nologin --gid revssh-read revssh-auth
    log "created user revssh-auth"
fi
if ! id -nG revssh-auth | tr ' ' '\n' | grep -qx 'revssh-read'; then
    usermod -aG revssh-read revssh-auth
fi
if ! id tunnel-r >/dev/null 2>&1; then
    useradd --system --home-dir /var/empty --no-create-home \
        --shell "$SHELL_LINK" --gid tunnel-r tunnel-r
    log "created user tunnel-r"
else
    # Clear any stale supplementary groups on the tunnel-r account.
    usermod -G "" tunnel-r
    usermod --home /var/empty --shell "$SHELL_LINK" --gid tunnel-r tunnel-r
fi
passwd -l revssh-auth >/dev/null 2>&1 || true
passwd -l tunnel-r >/dev/null 2>&1 || true
[[ "$(getent passwd tunnel-r | cut -d: -f7)" == "$SHELL_LINK" ]] || die "tunnel-r shell mismatch"
[[ "$(getent passwd revssh-auth | cut -d: -f6)" == "/var/empty" ]] || die "revssh-auth home mismatch"

# 4) Data/config directories and files (physical permissions per spec §3.0).
ensure_dir "$CONFIG_DIR" 0750 root:revssh-read
ensure_dir "$REGISTRY_DIR" 0751 root:revssh-read
ensure_dir "$SPOOL_PARENT" 0755 root:root
ensure_dir "$PENDING_DIR" 0700 tunnel-r:root

ensure_file_content "$CONFIG_FILE" '{"fleet_pubkeys":[]}' 0640 root:revssh-read
ensure_file_content "$REGISTRY_FILE" '{"version":1,"devices":[]}' 0640 root:revssh-read
if [[ -e "$REGISTRY_LOCK" || -L "$REGISTRY_LOCK" ]]; then
    # Never recreate the lock: an existing registry.lock must keep its inode. chown/chmod
    # only adjust metadata; they never allocate a new inode.
    [[ -L "$REGISTRY_LOCK" ]] && die "refusing symlink $REGISTRY_LOCK"
    [[ -f "$REGISTRY_LOCK" ]] || die "$REGISTRY_LOCK exists but is not a regular file"
    chown root:root "$REGISTRY_LOCK"
    chmod 0600 "$REGISTRY_LOCK"
    log "preserved existing $REGISTRY_LOCK (inode $(stat -c '%i' "$REGISTRY_LOCK"))"
else
    ensure_file_empty "$REGISTRY_LOCK" 0600 root:root
fi
ensure_file_empty "$BLACKLIST_FILE" 0640 root:tunnel-r

REGLOCK_INODE_AFTER="$(registry_lock_inode)"
printf '%s\n' "$REGLOCK_INODE_BEFORE" > "$BACKUP_DIR/registry.lock.inode.before"
printf '%s\n' "$REGLOCK_INODE_AFTER" > "$BACKUP_DIR/registry.lock.inode.after"
if [[ "$REGLOCK_INODE_BEFORE" != "absent" && "$REGLOCK_INODE_BEFORE" != "unknown" && "$REGLOCK_INODE_AFTER" != "$REGLOCK_INODE_BEFORE" ]]; then
    die "registry.lock inode changed during install ($REGLOCK_INODE_BEFORE -> $REGLOCK_INODE_AFTER); this must never happen"
fi

if [[ ! -e "$REGISTRY_BAK" ]]; then
    cp -a "$REGISTRY_FILE" "$REGISTRY_BAK"
    log "created $REGISTRY_BAK from current registry"
fi
chown root:root "$REGISTRY_BAK"
chmod 0600 "$REGISTRY_BAK"

# 5) Deploy sshd drop-in atomically.
TMP_CONF="$(mktemp /etc/ssh/sshd_config.d/.tunnel-r.conf.XXXXXX)"
cp "$CONF_SRC" "$TMP_CONF"
chown root:root "$TMP_CONF"
chmod 0644 "$TMP_CONF"
mv -f "$TMP_CONF" "$CONF_DST"
TMP_CONF=""
CONF_DEPLOYED=1
log "deployed $CONF_DST"

# 6) Validate before any reload; die/ERR roll back conf AND binary on any failure.
if ! sshd -t; then
    die "sshd -t failed after deployment; previous config and binary restored; NO reload performed"
fi

SNAP_AFTER="$(mktemp)"
if ! sshd -T -C user=tunnel > "$SNAP_AFTER"; then
    die "sshd -T -C user=tunnel failed; previous config and binary restored; NO reload performed"
fi
if ! diff -u "$SNAP_BEFORE" "$SNAP_AFTER" > "$BACKUP_DIR/sshd-T-user-tunnel.diff"; then
    die "sshd -T -C user=tunnel changed (see $BACKUP_DIR/sshd-T-user-tunnel.diff); previous config and binary restored; NO reload performed"
fi

MAIN_SHA_AFTER="$(sha256sum "$MAIN_SSHD_CONFIG" | awk '{print $1}')"
if [[ "$MAIN_SHA_AFTER" != "$MAIN_SHA_BEFORE" ]]; then
    die "$MAIN_SSHD_CONFIG sha256 changed; previous config and binary restored; NO reload performed"
fi

TUNNELR_DUMP="$BACKUP_DIR/sshd-T-user-tunnel-r.after"
if ! sshd -T -C user=tunnel-r > "$TUNNELR_DUMP" 2>&1; then
    die "sshd -T -C user=tunnel-r failed; previous config and binary restored; NO reload performed"
fi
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
    if ! grep -qiE "$pat" "$TUNNELR_DUMP"; then
        die "effective tunnel-r config missing expected pattern: $pat; previous config and binary restored; NO reload performed"
    fi
done

# 7) Reload (never restart). RELOAD_ATTEMPTED tells rollback_mutation that reload
# was reached, so after restoring the old config/binary it best-effort re-applies
# them with reload ssh (falling back to start ssh).
RELOAD_ATTEMPTED=1
if ! systemctl reload ssh; then
    die "systemctl reload ssh failed; previous config and binary restored"
fi
sleep 1
systemctl is-active --quiet ssh || die "ssh service is not active after reload; previous config and binary restored"
# Reload succeeded and ssh is active: publish is complete, stop treating later
# (non-service) steps as rollback triggers.
ROLLBACK_ARMED=0

MAIN_PID_AFTER="$(systemctl show -p MainPID --value ssh 2>/dev/null || true)"
printf '%s\n' "$MAIN_PID_AFTER" > "$BACKUP_DIR/ssh-mainpid.after"
if [[ "$MAIN_PID_AFTER" != "$MAIN_PID_BEFORE" ]]; then
    warn "ssh MainPID changed across reload: before=$MAIN_PID_BEFORE after=$MAIN_PID_AFTER (expected unchanged)"
fi

cp "$SNAP_AFTER" "$BACKUP_DIR/sshd-T-user-tunnel.after"
if command -v ufw >/dev/null 2>&1; then
    ufw status > "$BACKUP_DIR/ufw-status.after" 2>&1 || true
fi
if command -v docker >/dev/null 2>&1; then
    docker ps --format '{{.Names}}' 2>/dev/null | sort > "$BACKUP_DIR/docker-containers.after" || true
fi

# 8) One-time Include in /root/.ssh/config (idempotent, preserves body bytes).
if (( SKIP_SSH_INCLUDE )); then
    log "skipping /root/.ssh/config Include setup (--skip-ssh-include)"
else
    ensure_dir /root/.ssh 0700 root:root
    ensure_dir "$ROOT_SSH_CONFIG_D" 0700 root:root
    if [[ -L "$ROOT_SSH_CONFIG" ]]; then
        die "refusing to modify symlink $ROOT_SSH_CONFIG"
    fi
    if [[ -f "$ROOT_SSH_CONFIG" ]] && \
       grep -Eq '^[[:space:]]*Include[[:space:]]+(~|/root)/\.ssh/config\.d/revssh\.conf([[:space:]]|$)' "$ROOT_SSH_CONFIG"; then
        log "Include already present in $ROOT_SSH_CONFIG"
    else
        TMP_ROOT_CFG="$(mktemp /root/.ssh/.config.revssh.XXXXXX)"
        {
            printf '%s\n' "$ROOT_SSH_INCLUDE_LINE"
            if [[ -f "$ROOT_SSH_CONFIG" ]]; then
                cat "$ROOT_SSH_CONFIG"
            fi
        } > "$TMP_ROOT_CFG"
        chown root:root "$TMP_ROOT_CFG"
        chmod 0600 "$TMP_ROOT_CFG"
        mv -f "$TMP_ROOT_CFG" "$ROOT_SSH_CONFIG"
        TMP_ROOT_CFG=""
        log "prepended '$ROOT_SSH_INCLUDE_LINE' to $ROOT_SSH_CONFIG"
    fi
fi

if [[ -f "$BIN_PATH" ]]; then
    sha256sum "$BIN_PATH" | awk '{print $1}' > "$BACKUP_DIR/revssh.bin.after.sha256"
fi

log "deployment complete"
log "  backup: $BACKUP_DIR"
if (( BIN_INSTALLED )); then
    log "  binary: $BIN_PATH replaced (previous copy: $([ "$BIN_HAD_BACKUP" == 1 ] && echo "$BIN_BACKUP" || echo "none, fresh install"))"
fi
log "  next: populate $CONFIG_FILE fleet_pubkeys, run revssh doctor, then deploy_smoke.sh"
