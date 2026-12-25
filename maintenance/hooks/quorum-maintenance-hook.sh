#!/bin/sh
# quorum-maintenance-hook.sh — per-VM/container hook (chunk 4).
#
# Modes:
#   pre-shutdown  systemd ExecStop: report intent, request self-drain vote,
#                 wait bounded time for approval, NEVER block shutdown
#                 longer than QUORUM_HOOK_TIMEOUT (default 120s). Fail-open
#                 for shutdown itself, fail-closed for actuation: if the
#                 vote does not approve, we log and let shutdown proceed;
#                 nothing is started elsewhere by this hook.
#   propose       one-shot maintenance proposal (dry-run unless --execute)
#   failback      request failback vote for a proposal id
#   health        one healthcheck tick (see healthcheck_self_drain.py)
#
# Config (environment file, e.g. /etc/quorum-maintenance/hook.env, 0640):
#   QUORUMCTL_URL        sidecar base URL on LAN/tailnet
#   QUORUMCTL_PRINCIPAL  this member's principal name
#   QUORUMCTL_KEY_FILE   mode-0600 HMAC key file for this member
#   QUORUM_TARGET        registry target name for this VM/container
#   QUORUM_HOOK_TIMEOUT  seconds to wait for a vote (default 120)
#   QUORUMCTL_BIN        path to quorumctl.py (default /opt/quorum-maintenance/quorumctl.py)
set -u
MODE="${1:-propose}"
QUORUMCTL_BIN="${QUORUMCTL_BIN:-/opt/quorum-maintenance/quorumctl.py}"
TARGET="${QUORUM_TARGET:-$(hostname)}"
TIMEOUT="${QUORUM_HOOK_TIMEOUT:-120}"
log() { echo "quorum-hook[$MODE $TARGET]: $*" >&2; command -v logger >/dev/null && logger -t quorum-hook "$MODE $TARGET: $*" || true; }
ctl() { python3 "$QUORUMCTL_BIN" "$@"; }

case "$MODE" in
  pre-shutdown|propose)
    REASON="${2:-planned shutdown/maintenance of $TARGET}"
    OUT="$(ctl propose "$TARGET" --kind self_drain --reason "$REASON" 2>&1)" || {
      log "proposal failed (continuing shutdown): $OUT"; exit 0; }
    log "proposal: $OUT"
    PID="$(printf '%s' "$OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["proposal"]["id"])' 2>/dev/null || true)"
    [ -n "$PID" ] || { log "no proposal id parsed; continuing"; exit 0; }
    echo "$PID" > /run/quorum-maintenance-proposal.id 2>/dev/null || true
    # Bounded wait for the vote; shutdown proceeds either way.
    DEADLINE=$(( $(date +%s) + TIMEOUT ))
    while [ "$(date +%s)" -lt "$DEADLINE" ]; do
      STATE="$(ctl show "$PID" 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["proposal"]["state"])' 2>/dev/null || echo unknown)"
      case "$STATE" in
        approved|active) log "vote approved ($STATE); failover may proceed"; exit 0 ;;
        rejected|expired|cancelled) log "vote $STATE; no failover, shutdown proceeds (hold semantics)"; exit 0 ;;
      esac
      sleep 5
    done
    log "vote still pending after ${TIMEOUT}s; shutdown proceeds, proposal $PID left to expire"
    exit 0 ;;
  failback)
    PID="${2:-$(cat /run/quorum-maintenance-proposal.id 2>/dev/null || true)}"
    [ -n "$PID" ] || { log "no proposal id for failback"; exit 1; }
    ctl failback "$PID" --reason "maintenance complete on $TARGET" ;;
  health)
    exec python3 "$(dirname "$0")/healthcheck_self_drain.py" ;;
  *)
    echo "usage: $0 pre-shutdown|propose|failback [id]|health" >&2; exit 2 ;;
esac
