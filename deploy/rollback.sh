#!/usr/bin/env bash
# RevSSH T3 rollback: remove /etc/ssh/sshd_config.d/tunnel-r.conf, validate with
# sshd -t, reload ssh (never restart), and verify port 22 / tunnel@ continuity.
set -euo pipefail

CONF_DST="/etc/ssh/sshd_config.d/tunnel-r.conf"
MAIN_SSHD_CONFIG="/etc/ssh/sshd_config"
BACKUP_ROOT="/var/backups/revssh"
TUNNEL_PROBE_CMD="${REVSSH_TUNNEL_PROBE_CMD:-}"

DRY_RUN=0
SNAP_BEFORE=""
SNAP_AFTER=""
TUNNEL_PIDS=()

log()  { printf '[revssh-rollback] %s\n' "$*"; }
warn() { printf '[revssh-rollback][WARN] %s\n' "$*" >&2; }
die()  { printf '[revssh-rollback][ERROR] %s\n' "$*" >&2; exit 1; }

cleanup() {
    if [[ -n "$SNAP_BEFORE" ]]; then rm -f -- "$SNAP_BEFORE"; fi
    if [[ -n "$SNAP_AFTER" ]]; then rm -f -- "$SNAP_AFTER"; fi
    return 0
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage: rollback.sh [--dry-run] [--help]

Removes /etc/ssh/sshd_config.d/tunnel-r.conf, validates with sshd -t, reloads
ssh, and verifies port 22, sshd -T -C user=tunnel baseline, and tunnel@ health.

Optional environment:
  REVSSH_TUNNEL_PROBE_CMD="<command>"   Extra tunnel@ connectivity probe
                                        (must exit 0) run after reload.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1 (use --help)" ;;
    esac
done

[[ $EUID -eq 0 ]] || die "must run as root"
command -v sshd >/dev/null 2>&1 || die "sshd not found"
command -v systemctl >/dev/null 2>&1 || die "systemctl not found"
command -v ss >/dev/null 2>&1 || die "ss not found"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum not found"

systemctl is-active --quiet ssh || die "ssh service is not active; refusing rollback"
[[ -n "$(ss -ltnH '( sport = :22 )' | head -n1)" ]] || die "port 22 is not listening before rollback"

MAIN_SHA_BEFORE="$(sha256sum "$MAIN_SSHD_CONFIG" | awk '{print $1}')"
BASELINE_AVAILABLE=0
if sshd -t >/dev/null 2>&1; then
    SNAP_BEFORE="$(mktemp)"
    if sshd -T -C user=tunnel > "$SNAP_BEFORE" 2>/dev/null; then
        BASELINE_AVAILABLE=1
    else
        rm -f -- "$SNAP_BEFORE"
        SNAP_BEFORE=""
    fi
else
    warn "current config fails sshd -t (likely broken deployment); rollback will repair it"
fi

# Record existing tunnel@ session PIDs so we can assert reload did not drop them.
while read -r pid user args; do
    if [[ "$user" == "tunnel" && "$args" == *sshd* ]]; then
        TUNNEL_PIDS+=("$pid")
    fi
done < <(ps -eo pid=,user=,args= 2>/dev/null | awk '{pid=$1; user=$2; $1=""; $2=""; sub(/^ +/,""); print pid, user, $0}')

if (( ${#TUNNEL_PIDS[@]} > 0 )); then
    log "active tunnel@ sshd pids before rollback: ${TUNNEL_PIDS[*]}"
else
    log "no active tunnel@ sshd session before rollback (will verify config baseline + broker)"
fi

if (( DRY_RUN )); then
    log "[dry-run] preflight passed; no changes will be made"
    if [[ -f "$CONF_DST" ]]; then
        log "[dry-run] would backup $CONF_DST and remove it"
    else
        log "[dry-run] $CONF_DST already absent"
    fi
    log "[dry-run] would run sshd -t, systemctl reload ssh, verify port 22 and tunnel@ health"
    exit 0
fi

REMOVED=0
BACKUP_DIR=""
if [[ -f "$CONF_DST" ]]; then
    TS="$(date -u +%Y%m%dT%H%M%SZ)"
    BACKUP_DIR="$BACKUP_ROOT/rollback-$TS"
    if [[ -e "$BACKUP_DIR" ]]; then BACKUP_DIR="${BACKUP_DIR}-$$"; fi
    install -d -m 0700 "$BACKUP_ROOT"
    install -d -m 0700 "$BACKUP_DIR"
    cp -a "$CONF_DST" "$BACKUP_DIR/tunnel-r.conf"
    log "backed up $CONF_DST to $BACKUP_DIR/tunnel-r.conf"
    rm -f "$CONF_DST"
    REMOVED=1
    log "removed $CONF_DST"
else
    log "$CONF_DST already absent"
fi

restore_on_failure() {
    if [[ "$REMOVED" == 1 ]]; then
        cp -a "$BACKUP_DIR/tunnel-r.conf" "$CONF_DST"
        log "restored $CONF_DST from rollback backup"
    fi
}

if ! sshd -t; then
    restore_on_failure
    die "sshd -t failed after removing tunnel-r.conf; config restored; NO reload performed"
fi

MAIN_SHA_AFTER_REMOVE="$(sha256sum "$MAIN_SSHD_CONFIG" | awk '{print $1}')"
if [[ "$MAIN_SHA_AFTER_REMOVE" != "$MAIN_SHA_BEFORE" ]]; then
    restore_on_failure
    die "$MAIN_SSHD_CONFIG sha256 changed; config restored; NO reload performed"
fi

if ! systemctl reload ssh; then
    restore_on_failure
    die "systemctl reload ssh failed"
fi
sleep 1
systemctl is-active --quiet ssh || die "ssh service is not active after rollback reload"

# Verification: port 22, main config, tunnel baseline, tunnel@ sessions/broker.
FAIL=0
check_fail() { printf '[revssh-rollback][FAIL] %s\n' "$*" >&2; FAIL=1; }

if [[ -z "$(ss -ltnH '( sport = :22 )' | head -n1)" ]]; then
    check_fail "port 22 is not listening after rollback"
else
    log "verify: port 22 listening OK"
fi

MAIN_SHA_AFTER="$(sha256sum "$MAIN_SSHD_CONFIG" | awk '{print $1}')"
if [[ "$MAIN_SHA_AFTER" != "$MAIN_SHA_BEFORE" ]]; then
    check_fail "main sshd_config sha256 changed across rollback"
else
    log "verify: /etc/ssh/sshd_config sha256 unchanged OK"
fi

if [[ "$BASELINE_AVAILABLE" == 1 ]]; then
    SNAP_AFTER="$(mktemp)"
    if ! sshd -T -C user=tunnel > "$SNAP_AFTER" 2>/dev/null; then
        check_fail "sshd -T -C user=tunnel failed after rollback"
    elif ! diff -u "$SNAP_BEFORE" "$SNAP_AFTER" >/dev/null; then
        check_fail "sshd -T -C user=tunnel changed across rollback"
    else
        log "verify: sshd -T -C user=tunnel baseline unchanged OK"
    fi
else
    if ! sshd -T -C user=tunnel >/dev/null 2>&1; then
        check_fail "sshd -T -C user=tunnel failed after rollback"
    else
        log "verify: sshd -T -C user=tunnel valid (no pre-rollback baseline) OK"
    fi
fi

for pid in "${TUNNEL_PIDS[@]}"; do
    if ! kill -0 "$pid" 2>/dev/null; then
        check_fail "existing tunnel@ sshd pid $pid did not survive reload"
    fi
done
if (( ${#TUNNEL_PIDS[@]} > 0 )); then
    if [[ "$FAIL" == 0 ]]; then
        log "verify: active tunnel@ sessions survived reload OK"
    fi
fi

if [[ -z "$(ss -ltnH '( sport = :1883 )' | head -n1)" ]]; then
    check_fail "broker port 1883 is not listening (tunnel@ target health)"
else
    log "verify: broker 1883 listening OK"
fi

if [[ -n "$TUNNEL_PROBE_CMD" ]]; then
    log "running REVSSH_TUNNEL_PROBE_CMD"
    if ! bash -c "$TUNNEL_PROBE_CMD"; then
        check_fail "REVSSH_TUNNEL_PROBE_CMD failed"
    else
        log "verify: tunnel@ probe command OK"
    fi
elif (( ${#TUNNEL_PIDS[@]} == 0 )); then
    warn "no active tunnel@ session and REVSSH_TUNNEL_PROBE_CMD unset; verified sshd baseline + broker only"
fi

if [[ "$FAIL" != 0 ]]; then
    die "rollback verification failed"
fi
log "rollback complete"
if [[ -n "$BACKUP_DIR" ]]; then
    log "rollback backup: $BACKUP_DIR"
fi
