#!/usr/bin/env python3
"""Healthcheck self-drain: a votable system that detects its own sustained
failure requests to be failed away from (chunk 4).

Hysteresis / flap suppression:
- Requires N consecutive failed checks (default 5) before proposing.
- One proposal per cooldown window (default 6 h), max per day (default 2).
- Exponential backoff after each proposal that does not approve:
  cooldown doubles up to 24 h. A passing check resets the fail streak
  but not the cooldown (flapping must not re-arm the drain).
- Dry-run default: proposal is dry_run; actuation still needs operator
  execute + server execute_enabled. Report-only targets stay report-only.

Env: QUORUM_TARGET, QUORUM_HEALTH_CMD (shell command; exit 0 = healthy),
QUORUM_STATE_FILE, QUORUM_FAIL_THRESHOLD, QUORUM_COOLDOWN_SECONDS,
QUORUM_MAX_PER_DAY, plus QUORUMCTL_* for the client (see hook script).
Exit 0 always except misconfiguration: a health timer must not fail loudly
into systemd restart loops.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from quorumctl import Client, load_key  # noqa: E402


def decide(state: dict, healthy: bool, now_ts: float,
           threshold: int, cooldown: int, max_per_day: int) -> tuple[dict, bool]:
    """Pure state machine (unit-tested). Returns (new_state, should_propose)."""
    s = dict(state)
    s.setdefault("fail_streak", 0)
    s.setdefault("proposals", [])          # timestamps
    s.setdefault("backoff_multiplier", 1)
    s.setdefault("last_proposal_at", 0)
    if healthy:
        s["fail_streak"] = 0
        return s, False
    s["fail_streak"] += 1
    if s["fail_streak"] < threshold:
        return s, False
    day_ago = now_ts - 86400
    s["proposals"] = [t for t in s["proposals"] if t > day_ago]
    if len(s["proposals"]) >= max_per_day:
        return s, False
    effective_cooldown = min(cooldown * s["backoff_multiplier"], 86400)
    if now_ts - s["last_proposal_at"] < effective_cooldown:
        return s, False
    s["proposals"].append(now_ts)
    s["last_proposal_at"] = now_ts
    s["fail_streak"] = 0
    s["backoff_multiplier"] = min(s["backoff_multiplier"] * 2, 16)
    return s, True


def main() -> int:
    target = os.environ.get("QUORUM_TARGET")
    cmd = os.environ.get("QUORUM_HEALTH_CMD")
    if not target or not cmd:
        print("QUORUM_TARGET and QUORUM_HEALTH_CMD required", file=sys.stderr)
        return 2
    state_path = Path(os.environ.get(
        "QUORUM_STATE_FILE", "/var/lib/quorum-maintenance/health-state.json"))
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    healthy = subprocess.run(cmd, shell=True, timeout=60,
                             capture_output=True).returncode == 0
    state, propose = decide(
        state, healthy, time.time(),
        int(os.environ.get("QUORUM_FAIL_THRESHOLD", "5")),
        int(os.environ.get("QUORUM_COOLDOWN_SECONDS", "21600")),
        int(os.environ.get("QUORUM_MAX_PER_DAY", "2")))
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(state, indent=2) + "\n")
    print(json.dumps({"target": target, "healthy": healthy,
                      "fail_streak": state["fail_streak"],
                      "proposing_self_drain": propose}))
    if not propose:
        return 0
    client = Client(os.environ.get("QUORUMCTL_URL", "http://127.0.0.1:8792"),
                    os.environ.get("QUORUMCTL_PRINCIPAL", target),
                    load_key(os.environ.get("QUORUMCTL_KEY_FILE")))
    code, out = client.call("POST", "/api/v1/proposals", {
        "target": target, "kind": "self_drain",
        "reason": f"sustained health failure on {target} "
                  f"(cmd: {cmd[:120]})"})
    print(json.dumps({"proposal_http": code, "response": out}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
