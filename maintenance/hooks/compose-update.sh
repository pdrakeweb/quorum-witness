#!/bin/sh
# compose-update.sh — container-level maintenance wrapper (chunk 4).
#
#   propose -> vote -> failover -> update -> failback vote
#
# Usage: compose-update.sh <target> <compose-dir> [service...]
# Dry-run by default: proposals are dry_run and the update command is only
# printed. Set QUORUM_EXECUTE=1 (operator principal + votable target +
# server execute_enabled) to actually pull/up. The local container is
# never stopped by this wrapper before an approved vote; with dry-run it
# is never stopped at all.
set -eu
TARGET="${1:?target name}"; DIR="${2:?compose dir}"; shift 2
QUORUMCTL_BIN="${QUORUMCTL_BIN:-/opt/quorum-maintenance/quorumctl.py}"
TIMEOUT="${QUORUM_HOOK_TIMEOUT:-600}"
ctl() { python3 "$QUORUMCTL_BIN" "$@"; }
pid_of() { python3 -c 'import json,sys; print(json.load(sys.stdin)["proposal"]["id"])'; }
state_of() { ctl show "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["proposal"]["state"])'; }
wait_vote() {
  DEADLINE=$(( $(date +%s) + TIMEOUT ))
  while [ "$(date +%s)" -lt "$DEADLINE" ]; do
    S="$(state_of "$1")"
    case "$S" in approved|active|completed) echo "$S"; return 0 ;;
                 rejected|expired|cancelled) echo "$S"; return 1 ;; esac
    sleep 5
  done
  echo "timeout"; return 1
}

echo "[1/5] propose maintenance for $TARGET (dry-run unless QUORUM_EXECUTE=1)"
EXEC=""; [ "${QUORUM_EXECUTE:-0}" = "1" ] && EXEC="--execute"
# shellcheck disable=SC2086
PID="$(ctl propose "$TARGET" --kind maintenance $EXEC \
  --reason "compose update in $DIR" | pid_of)"
echo "      proposal $PID"
echo "[2/5] waiting for quorum vote (max ${TIMEOUT}s)"
wait_vote "$PID" || { echo "vote did not approve; aborting, nothing touched"; exit 1; }
echo "[3/5] failover approved (actuation is the sidecar/failoverctl hook)"
echo "[4/5] updating containers in $DIR"
if [ "${QUORUM_EXECUTE:-0}" = "1" ]; then
  (cd "$DIR" && docker compose pull "$@" && docker compose up -d "$@")
else
  echo "      DRY-RUN: would run: (cd $DIR && docker compose pull $* && docker compose up -d $*)"
fi
echo "[5/5] requesting failback vote"
# shellcheck disable=SC2086
FB="$(ctl failback "$PID" $EXEC --reason "compose update complete" | pid_of)"
echo "      failback proposal $FB"
wait_vote "$FB" || { echo "failback vote did not approve; service stays on standby (hold)"; exit 1; }
ctl complete "$PID" >/dev/null || true
echo "done: $TARGET updated and failed back"
