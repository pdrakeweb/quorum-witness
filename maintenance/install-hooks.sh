#!/bin/sh
# install-hooks.sh — install quorum maintenance hooks on ONE host.
# Operator-run script: dry-run by default, prints every step.
#
# Usage (on the target host, as root or with sudo):
#   ./install-hooks.sh --target <registry-name> [--sidecar] [--execute]
#   --target   registry target name for this VM/container/host
#   --sidecar  also install+enable the API sidecar (observer hosts only)
#   --execute  actually write files / enable units (default: dry-run)
#
# Hooks install in report-only/dry-run mode: proposals are dry_run and the
# sidecar ships execute_enabled=false. Nothing here moves a service.
# Expects: QUORUMCTL_URL in env or edits /etc/quorum-maintenance/hook.env
# afterwards; per-member key must be provisioned separately (0600) — this
# script generates one ONLY if absent and prints where, never the value.
set -eu
TARGET=""; SIDECAR=0; EXECUTE=0
while [ $# -gt 0 ]; do case "$1" in
  --target) TARGET="$2"; shift 2 ;;
  --sidecar) SIDECAR=1; shift ;;
  --execute) EXECUTE=1; shift ;;
  *) echo "unknown arg $1" >&2; exit 2 ;;
esac; done
[ -n "$TARGET" ] || { echo "--target required" >&2; exit 2; }
SRC="$(cd "$(dirname "$0")" && pwd)"
run() { echo "+ $*"; [ "$EXECUTE" = "1" ] && "$@" || true; }
echo "== quorum maintenance hooks for target '$TARGET' (execute=$EXECUTE sidecar=$SIDECAR)"
echo "[1/5] directories"
run mkdir -p /opt/quorum-maintenance/hooks /etc/quorum-maintenance /var/lib/quorum-maintenance
echo "[2/5] program files -> /opt/quorum-maintenance"
run cp "$SRC/quorumctl.py" /opt/quorum-maintenance/quorumctl.py
run cp "$SRC/hooks/quorum-maintenance-hook.sh" "$SRC/hooks/compose-update.sh" \
       "$SRC/hooks/healthcheck_self_drain.py" /opt/quorum-maintenance/hooks/
run chmod +x /opt/quorum-maintenance/quorumctl.py /opt/quorum-maintenance/hooks/*
echo "[3/5] hook.env (only if absent; edit URL/principal/health cmd after)"
if [ ! -f /etc/quorum-maintenance/hook.env ]; then
  if [ "$EXECUTE" = "1" ]; then
    cat > /etc/quorum-maintenance/hook.env <<EOF
QUORUMCTL_URL=${QUORUMCTL_URL:-http://127.0.0.1:8792}
QUORUMCTL_PRINCIPAL=$TARGET
QUORUMCTL_KEY_FILE=/etc/quorum-maintenance/member.key
QUORUM_TARGET=$TARGET
QUORUM_HOOK_TIMEOUT=120
# QUORUM_HEALTH_CMD=/usr/bin/true
EOF
    chmod 640 /etc/quorum-maintenance/hook.env
  else echo "+ write /etc/quorum-maintenance/hook.env (target=$TARGET)"; fi
else echo "      exists, leaving as-is"; fi
echo "[4/5] member key (only if absent; register its hash/principal on the sidecar)"
if [ ! -f /etc/quorum-maintenance/member.key ]; then
  if [ "$EXECUTE" = "1" ]; then
    umask 077; python3 "$SRC/quorumctl.py" keygen 2>/dev/null > /etc/quorum-maintenance/member.key
    chmod 600 /etc/quorum-maintenance/member.key
    echo "      generated /etc/quorum-maintenance/member.key (0600). Provision"
    echo "      this principal on the sidecar config out-of-band; never commit it."
  else echo "+ generate /etc/quorum-maintenance/member.key (0600)"; fi
else echo "      exists, leaving as-is"; fi
echo "[5/5] systemd units (hook + healthcheck timer; sidecar if requested)"
run cp "$SRC/systemd/quorum-maintenance-hook.service" \
       "$SRC/systemd/quorum-healthcheck.service" \
       "$SRC/systemd/quorum-healthcheck.timer" /etc/systemd/system/
[ "$SIDECAR" = "1" ] && run cp "$SRC/systemd/quorum-maintenance-sidecar.service" /etc/systemd/system/
run systemctl daemon-reload
run systemctl enable quorum-maintenance-hook.service quorum-healthcheck.timer
[ "$SIDECAR" = "1" ] && run systemctl enable --now quorum-maintenance-sidecar.service
run systemctl start quorum-healthcheck.timer
echo "done. Verify: systemctl status quorum-maintenance-hook quorum-healthcheck.timer"
echo "Test (dry-run): QUORUM_TARGET=$TARGET /opt/quorum-maintenance/hooks/quorum-maintenance-hook.sh propose 'install test'"
