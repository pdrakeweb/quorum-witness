#!/usr/bin/env python3
"""quorumctl: maintenance proposal/vote/failback sidecar + operator CLI.

Chunk 4: every VM/container managed by cluster quorum can
request maintenance/failover; an operator drives it via
API/CLI; a container reports intent, gets a vote, failover happens, the
container updates, then a failback vote returns it. Every votable system
hooks shutdown/health checks to request to be failed away from.

Safety model (mirrors failoverctl.py):
- Dry-run is the default everywhere. A proposal is dry_run unless an
  operator explicitly sends execute=true, and even then the sidecar only
  runs an actuation command when config execute_enabled=true (default
  false). Triple gate: approved vote + execute proposal + execute_enabled.
- No majority = hold. Weighted tally over the voter registry; a proposal
  is approved only with > majority_fraction of total weight approving,
  at least min_voters distinct voters and min_domains distinct domains.
  Rejection needs the same majority against. Anything else stays voting
  until TTL expiry -> expired (hold, nothing moves).
- Authenticated local API only: HMAC-SHA256 signed requests with a
  per-operator/per-member key (key files mode 0600, never in a repo),
  timestamp window + nonce replay cache, source CIDR allowlist
  (loopback + RFC1918 + tailnet CGNAT by default), and the server
  refuses to bind a public address unless explicitly overridden.
  Ed25519 vote signatures from the observer (chunk 2) are accepted and
  stored verbatim in the vote record; HMAC is the transport auth here
  because stdlib Python has no Ed25519 verifier. Schema: docs/maintenance-api.md
- Operator override requires the operator role and the current fencing
  epoch; it increments the epoch, so a stale override cannot replay.
- Append-only audit log (JSONL) with a SHA-256 hash chain.

Stdlib only. Python 3.10+.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1
KINDS = {"maintenance", "failback", "self_drain", "override"}
SCOPES = {"host", "vm", "container", "service"}
STATES = {"proposed", "voting", "approved", "rejected", "expired",
          "executing", "active", "failback_proposed", "completed",
          "overridden", "cancelled"}
DEFAULT_ALLOW_CIDRS = ["127.0.0.0/8", "::1/128", "10.0.0.0/8",
                       "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]
ROLES = {"operator", "member", "voter", "readonly"}


def now() -> float:
    return time.time()


def iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(now() if ts is None else ts,
                                  timezone.utc).isoformat()


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


# ------------------------------------------------------------------ signing
def sign_request(key: bytes, method: str, path: str, body: bytes,
                 ts: int, nonce: str) -> str:
    msg = b"\n".join([method.upper().encode(), path.encode(),
                      str(ts).encode(), nonce.encode(),
                      hashlib.sha256(body).hexdigest().encode()])
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def load_key(path: str | None, env: str = "QUORUMCTL_KEY") -> bytes:
    """Key from env (hex) or a 0600 file containing hex. Never logged."""
    raw = os.environ.get(env, "").strip()
    if not raw and path:
        p = Path(path).expanduser()
        if p.stat().st_mode & 0o077:
            raise SystemExit(f"key file {p} must be mode 0600")
        raw = p.read_text().strip()
    if not raw:
        raise SystemExit(f"no key: set ${env} (hex) or pass --key-file")
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        key = raw.encode()
    if len(key) < 16:
        raise SystemExit("key too short (need >=16 bytes, use 32)")
    return key


def keygen() -> tuple[str, str]:
    return secrets.token_hex(32), secrets.token_hex(8)


# ------------------------------------------------------------------ config
@dataclass
class Config:
    bind: str = "127.0.0.1"
    port: int = 8792
    state_path: str = "/var/lib/quorum-maintenance/state.json"
    audit_path: str = "/var/lib/quorum-maintenance/audit.jsonl"
    execute_enabled: bool = False
    allow_cidrs: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOW_CIDRS))
    # principals: name -> {key_hex_file|key_env, role, voter?, weight?, domain?}
    principals: dict[str, dict[str, Any]] = field(default_factory=dict)
    # voters: name -> {weight, domain}  (mirror of observer registry)
    voters: dict[str, dict[str, Any]] = field(default_factory=dict)
    # targets: name -> {scope, host, standby: [...], mode: report-only|votable,
    #                   actuate_command: [...]|null, failback_command: [...]|null}
    targets: dict[str, dict[str, Any]] = field(default_factory=dict)
    rules: dict[str, Any] = field(default_factory=lambda: {
        "majority_fraction": 0.5, "min_voters": 2, "min_domains": 2,
        "default_ttl_seconds": 900, "max_ttl_seconds": 86400,
        "clock_skew_seconds": 120})
    rate_limit: dict[str, Any] = field(default_factory=lambda: {
        "max_proposals_per_requester_per_hour": 6,
        "min_seconds_between_proposals_same_target": 300})

    @classmethod
    def load(cls, path: Path) -> "Config":
        data = json.loads(path.read_text())
        known = {f for f in cls.__dataclass_fields__}
        unknown = set(data) - known
        if unknown:
            raise SystemExit(f"unknown config keys: {sorted(unknown)}")
        cfg = cls(**data)
        cfg.validate()
        return cfg

    def validate(self) -> None:
        ip = ipaddress.ip_address(self.bind)
        allowed_bind = [ipaddress.ip_network(c) for c in
                        ("127.0.0.0/8", "::1/128", "10.0.0.0/8",
                         "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]
        if not any(ip.version == n.version and ip in n for n in allowed_bind):
            if os.environ.get("QUORUMCTL_ALLOW_PUBLIC_BIND") != "1":
                raise SystemExit(
                    f"refusing public bind {self.bind}; LAN/tailnet only "
                    "(set QUORUMCTL_ALLOW_PUBLIC_BIND=1 to override)")
        for name, p in self.principals.items():
            if p.get("role") not in ROLES:
                raise SystemExit(f"principal {name}: bad role {p.get('role')}")
        for name, t in self.targets.items():
            if t.get("scope", "service") not in SCOPES:
                raise SystemExit(f"target {name}: bad scope")
            if t.get("mode", "report-only") not in ("report-only", "votable"):
                raise SystemExit(f"target {name}: bad mode")


# ------------------------------------------------------------------ store
class Store:
    """State + hash-chained append-only audit. One lock, atomic state saves."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.lock = threading.Lock()
        self.state_path = Path(cfg.state_path)
        self.audit_path = Path(cfg.audit_path)
        self.state: dict[str, Any] = {"epoch": 0, "proposals": {}}
        if self.state_path.exists():
            self.state = json.loads(self.state_path.read_text())
        self._last_hash = self._audit_tail_hash()
        self._nonces: dict[str, float] = {}

    def _audit_tail_hash(self) -> str:
        if not self.audit_path.exists():
            return "genesis"
        last = ""
        for line in self.audit_path.read_text().splitlines():
            if line.strip():
                last = line
        if not last:
            return "genesis"
        try:
            return json.loads(last).get("hash", "genesis")
        except json.JSONDecodeError:
            return "genesis"

    def audit(self, event: str, **fields: Any) -> dict[str, Any]:
        rec = {"ts": iso(), "epoch": self.state["epoch"], "event": event,
               **fields, "prev_hash": self._last_hash}
        rec["hash"] = hashlib.sha256(canonical(rec)).hexdigest()
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_path.open("a") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._last_hash = rec["hash"]
        return rec

    def save(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=2, sort_keys=True) + "\n")
        os.chmod(tmp, 0o600)
        tmp.replace(self.state_path)

    def audit_tail(self, limit: int = 100) -> list[dict[str, Any]]:
        if not self.audit_path.exists():
            return []
        lines = [l for l in self.audit_path.read_text().splitlines() if l.strip()]
        return [json.loads(l) for l in lines[-limit:]]


def verify_audit_chain(path: Path) -> tuple[bool, int, str]:
    prev, n = "genesis", 0
    if not path.exists():
        return True, 0, "no audit file"
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        claimed = rec.pop("hash", None)
        if rec.get("prev_hash") != prev:
            return False, n, f"prev_hash mismatch at record {n}"
        if hashlib.sha256(canonical(rec)).hexdigest() != claimed:
            return False, n, f"hash mismatch at record {n}"
        prev, n = claimed, n + 1
    return True, n, "ok"


# ------------------------------------------------------------------ tally
def tally(cfg: Config, proposal: dict[str, Any]) -> dict[str, Any]:
    """Weighted tally. Tolerant of chunk-2 vote records: extra fields
    (signature, observation refs) are preserved, unknown decisions abstain."""
    total = sum(float(v.get("weight", 1)) for v in cfg.voters.values())
    approve = reject = 0.0
    voters_seen, domains = set(), set()
    for vote in proposal.get("votes", []):
        name = vote.get("voter")
        reg = cfg.voters.get(name)
        if reg is None or name in voters_seen:
            continue  # unregistered or duplicate: never counts twice
        voters_seen.add(name)
        domains.add(reg.get("domain", "unknown"))
        w = float(reg.get("weight", 1))
        if vote.get("decision") == "approve":
            approve += w
        elif vote.get("decision") == "reject":
            reject += w
    need = total * float(cfg.rules["majority_fraction"])
    enough = (len(voters_seen) >= int(cfg.rules["min_voters"])
              and len(domains) >= int(cfg.rules["min_domains"]))
    verdict = "voting"
    if enough and approve > need:
        verdict = "approved"
    elif enough and reject > need:
        verdict = "rejected"
    return {"total_weight": total, "approve_weight": approve,
            "reject_weight": reject, "need_over": need,
            "voters": sorted(voters_seen), "domains": sorted(domains),
            "verdict": verdict}


# ------------------------------------------------------------------ core
class Maintenance:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.store = Store(cfg)

    # -- helpers
    def _expire_locked(self) -> None:
        changed = False
        for p in self.store.state["proposals"].values():
            if p["state"] in ("proposed", "voting") and now() > p["expires_at"]:
                p["state"] = "expired"
                self.store.audit("proposal_expired", proposal_id=p["id"],
                                 target=p["target"])
                changed = True
        if changed:
            self.store.save()

    def _rate_check_locked(self, requester: str, target: str, kind: str = 'maintenance') -> str | None:
        rl = self.cfg.rate_limit
        hour_ago = now() - 3600
        recent = [p for p in self.store.state["proposals"].values()
                  if p["requester"] == requester and p["created_at"] > hour_ago]
        if len(recent) >= int(rl["max_proposals_per_requester_per_hour"]):
            return "rate limit: too many proposals this hour"
        gap = int(rl["min_seconds_between_proposals_same_target"])
        same = [p for p in self.store.state["proposals"].values()
                if p["target"] == target
                and p["state"] in ("proposed", "voting", "approved",
                                   "executing", "active")]
        if same:
            return f"target {target} already has an open proposal {same[0]['id']}"
        last = max((p["created_at"] for p in
                    self.store.state["proposals"].values()
                    if p["target"] == target), default=0)
        if kind != "failback" and now() - last < gap:
            return f"rate limit: {target} proposed {int(now()-last)}s ago (<{gap}s)"
        return None

    # -- operations (each returns (http_status, body))
    def propose(self, principal: str, role: str, body: dict[str, Any]):
        with self.store.lock:
            self._expire_locked()
            kind = body.get("kind", "maintenance")
            target = body.get("target", "")
            if kind not in KINDS:
                return 400, {"error": f"kind must be one of {sorted(KINDS)}"}
            tgt = self.cfg.targets.get(target)
            if tgt is None:
                return 404, {"error": f"unknown target {target!r}; "
                                      "register it in the target registry first"}
            execute = bool(body.get("execute", False))
            if execute and role != "operator":
                return 403, {"error": "execute=true requires operator role"}
            if execute and tgt.get("mode") != "votable":
                return 409, {"error": f"target {target} is report-only; "
                                      "execute refused"}
            err = self._rate_check_locked(principal, target, kind)
            if err:
                return 429, {"error": err}
            ttl = int(body.get("ttl_seconds",
                               self.cfg.rules["default_ttl_seconds"]))
            ttl = max(60, min(ttl, int(self.cfg.rules["max_ttl_seconds"])))
            proposal = {
                "v": SCHEMA_VERSION, "id": uuid.uuid4().hex[:16],
                "kind": kind, "target": target,
                "scope": body.get("scope", tgt.get("scope", "service")),
                "requester": principal, "reason": str(body.get("reason", ""))[:500],
                "standby": body.get("standby") or tgt.get("standby", []),
                "dry_run": not execute, "state": "voting",
                "created_at": now(), "expires_at": now() + ttl,
                "epoch": self.store.state["epoch"], "votes": [],
                "window": body.get("window"),  # opaque, chunk-2 compatible
            }
            self.store.state["proposals"][proposal["id"]] = proposal
            self.store.audit("proposal_created", proposal_id=proposal["id"],
                             kind=kind, target=target, requester=principal,
                             dry_run=proposal["dry_run"],
                             reason=proposal["reason"])
            self.store.save()
            return 201, {"proposal": proposal,
                         "tally": tally(self.cfg, proposal)}

    def vote(self, principal: str, role: str, pid: str, body: dict[str, Any]):
        with self.store.lock:
            self._expire_locked()
            p = self.store.state["proposals"].get(pid)
            if p is None:
                return 404, {"error": "unknown proposal"}
            if p["state"] != "voting":
                return 409, {"error": f"proposal is {p['state']}, not voting"}
            voter = body.get("voter") or principal
            if voter not in self.cfg.voters:
                return 403, {"error": f"{voter!r} is not a registered voter"}
            # A principal may only vote as itself unless operator relays a
            # signed observer vote (signature stored verbatim for chunk 2).
            if voter != principal and role != "operator" \
                    and not body.get("signature"):
                return 403, {"error": "cannot vote as another voter unsigned"}
            decision = body.get("decision")
            if decision not in ("approve", "reject", "abstain"):
                return 400, {"error": "decision must be approve|reject|abstain"}
            p["votes"] = [v for v in p["votes"] if v.get("voter") != voter]
            vote = {"voter": voter, "decision": decision,
                    "reason": str(body.get("reason", ""))[:500],
                    "ts": now(), "relayed_by": principal}
            for extra in ("signature", "public_key", "observation_ref"):
                if body.get(extra):
                    vote[extra] = body[extra]
            p["votes"].append(vote)
            t = tally(self.cfg, p)
            self.store.audit("vote_cast", proposal_id=pid, voter=voter,
                             decision=decision, tally=t)
            if t["verdict"] in ("approved", "rejected"):
                p["state"] = t["verdict"]
                p["decided_at"] = now()
                self.store.audit("proposal_decided", proposal_id=pid,
                                 verdict=t["verdict"], tally=t,
                                 dry_run=p["dry_run"])
                if t["verdict"] == "approved":
                    self._maybe_execute_locked(p)
            self.store.save()
            return 200, {"proposal": p, "tally": t}

    def _maybe_execute_locked(self, p: dict[str, Any]) -> None:
        """Triple gate. Dry-run and report-only never actuate."""
        tgt = self.cfg.targets.get(p["target"], {})
        cmd = tgt.get("failback_command") if p["kind"] == "failback" \
            else tgt.get("actuate_command")
        if p["dry_run"] or not self.cfg.execute_enabled or not cmd:
            p["state"] = "active" if p["kind"] != "failback" else "completed"
            self.store.audit("execution_skipped", proposal_id=p["id"],
                             dry_run=p["dry_run"],
                             execute_enabled=self.cfg.execute_enabled,
                             has_command=bool(cmd),
                             note="approved; no actuation (gate closed)")
            return
        p["state"] = "executing"
        self.store.audit("execution_started", proposal_id=p["id"],
                         target=p["target"], command=cmd)
        env = dict(os.environ, QUORUM_PROPOSAL_ID=p["id"],
                   QUORUM_TARGET=p["target"], QUORUM_KIND=p["kind"],
                   QUORUM_EPOCH=str(self.store.state["epoch"]))
        try:
            r = subprocess.run(cmd, timeout=1800, capture_output=True,
                               text=True, env=env)
            ok = r.returncode == 0
            self.store.audit("execution_finished", proposal_id=p["id"],
                             returncode=r.returncode,
                             stdout_tail=r.stdout[-2000:],
                             stderr_tail=r.stderr[-2000:])
        except (OSError, subprocess.TimeoutExpired) as exc:
            ok = False
            self.store.audit("execution_failed", proposal_id=p["id"],
                             error=str(exc))
        p["state"] = ("active" if p["kind"] != "failback" else "completed") \
            if ok else "overridden"

    def failback(self, principal: str, role: str, pid: str,
                 body: dict[str, Any]):
        with self.store.lock:
            p = self.store.state["proposals"].get(pid)
            if p is None:
                return 404, {"error": "unknown proposal"}
            if p["state"] not in ("active", "approved"):
                return 409, {"error": f"cannot failback from {p['state']}"}
            p["state"] = "failback_proposed"
            self.store.audit("failback_requested", proposal_id=pid,
                             requester=principal)
            self.store.save()
        # Failback is its own votable proposal against the same target.
        return self.propose(principal, role, {
            "kind": "failback", "target": p["target"],
            "reason": body.get("reason", f"failback of {pid}"),
            "execute": bool(body.get("execute", False)),
            "ttl_seconds": body.get("ttl_seconds",
                                    self.cfg.rules["default_ttl_seconds"])})

    def complete(self, principal: str, role: str, pid: str,
                 body: dict[str, Any]):
        with self.store.lock:
            p = self.store.state["proposals"].get(pid)
            if p is None:
                return 404, {"error": "unknown proposal"}
            if p["state"] not in ("active", "failback_proposed", "approved"):
                return 409, {"error": f"cannot complete from {p['state']}"}
            p["state"] = "completed"
            self.store.audit("proposal_completed", proposal_id=pid,
                             by=principal, note=str(body.get("note", ""))[:500])
            self.store.save()
            return 200, {"proposal": p}

    def cancel(self, principal: str, role: str, pid: str):
        with self.store.lock:
            p = self.store.state["proposals"].get(pid)
            if p is None:
                return 404, {"error": "unknown proposal"}
            if principal != p["requester"] and role != "operator":
                return 403, {"error": "only requester or operator can cancel"}
            if p["state"] not in ("proposed", "voting"):
                return 409, {"error": f"cannot cancel from {p['state']}"}
            p["state"] = "cancelled"
            self.store.audit("proposal_cancelled", proposal_id=pid,
                             by=principal)
            self.store.save()
            return 200, {"proposal": p}

    def override(self, principal: str, role: str, body: dict[str, Any]):
        """Operator override with fencing: caller must present the current
        epoch; success increments it, fencing every stale actor."""
        with self.store.lock:
            if role != "operator":
                return 403, {"error": "override requires operator role"}
            fence = body.get("fence_epoch")
            current = self.store.state["epoch"]
            if fence != current:
                return 409, {"error": f"fencing: current epoch is {current}, "
                                      f"you presented {fence!r}; re-read status"}
            action = body.get("action")
            if action not in ("force_approve", "force_reject", "hold",
                              "release_hold"):
                return 400, {"error": "action must be force_approve|"
                                      "force_reject|hold|release_hold"}
            pid = body.get("proposal_id")
            p = self.store.state["proposals"].get(pid) if pid else None
            if action in ("force_approve", "force_reject") and p is None:
                return 404, {"error": "unknown proposal"}
            self.store.state["epoch"] = current + 1
            if p is not None and action == "force_approve":
                p["state"] = "approved"
                self._maybe_execute_locked(p)
            elif p is not None and action == "force_reject":
                p["state"] = "rejected"
            if action == "hold":
                self.store.state["hold"] = True
            if action == "release_hold":
                self.store.state["hold"] = False
            self.store.audit("operator_override", by=principal, action=action,
                             proposal_id=pid,
                             reason=str(body.get("reason", ""))[:500],
                             new_epoch=self.store.state["epoch"])
            self.store.save()
            return 200, {"epoch": self.store.state["epoch"],
                         "proposal": p, "hold": self.store.state.get("hold", False)}

    def status(self):
        with self.store.lock:
            self._expire_locked()
            props = list(self.store.state["proposals"].values())
            return 200, {
                "v": SCHEMA_VERSION, "epoch": self.store.state["epoch"],
                "hold": self.store.state.get("hold", False),
                "execute_enabled": self.cfg.execute_enabled,
                "voters": self.cfg.voters,
                "targets": {k: {kk: vv for kk, vv in v.items()
                                if kk not in ("actuate_command",
                                              "failback_command")}
                            for k, v in self.cfg.targets.items()},
                "open_proposals": [p for p in props if p["state"] in
                                   ("proposed", "voting", "approved",
                                    "executing", "active",
                                    "failback_proposed")],
                "proposal_count": len(props)}


# ------------------------------------------------------------------ HTTP API
def make_handler(core: Maintenance):
    cfg = core.cfg
    allow = [ipaddress.ip_network(c) for c in cfg.allow_cidrs]
    keys: dict[str, tuple[bytes, str]] = {}
    for name, p in cfg.principals.items():
        if p.get("key_file"):
            keys[name] = (load_key(p["key_file"], env="\0unused"), p["role"])
        elif p.get("key_env"):
            keys[name] = (load_key(None, env=p["key_env"]), p["role"])

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # quiet; audit log is the record
            pass

        def _send(self, code: int, body: dict[str, Any]):
            data = json.dumps(body, sort_keys=True).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _auth(self, method: str, path: str, body: bytes):
            """Returns (principal, role) or None after sending an error."""
            try:
                src = ipaddress.ip_address(self.client_address[0])
            except ValueError:
                src = None
            if src is None or not any(src in net for net in allow):
                self._send(403, {"error": "source not in LAN/tailnet allowlist"})
                return None
            name = self.headers.get("X-Quorum-Principal", "")
            ts_raw = self.headers.get("X-Quorum-Timestamp", "")
            nonce = self.headers.get("X-Quorum-Nonce", "")
            sig = self.headers.get("X-Quorum-Signature", "")
            entry = keys.get(name)
            if entry is None or not ts_raw.isdigit() or not nonce or not sig:
                self._send(401, {"error": "missing/unknown signed-request headers"})
                return None
            ts = int(ts_raw)
            if abs(now() - ts) > int(cfg.rules["clock_skew_seconds"]):
                self._send(401, {"error": "timestamp outside skew window"})
                return None
            key, role = entry
            expect = sign_request(key, method, path, body, ts, nonce)
            if not hmac.compare_digest(expect, sig):
                self._send(401, {"error": "bad signature"})
                return None
            with core.store.lock:
                seen = core.store._nonces
                cutoff = now() - 2 * int(cfg.rules["clock_skew_seconds"])
                for n in [n for n, t in seen.items() if t < cutoff]:
                    del seen[n]
                if nonce in seen:
                    self._send(401, {"error": "nonce replay"})
                    return None
                seen[nonce] = now()
            return name, role

        def _route(self, method: str):
            path = self.path.split("?", 1)[0]
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            if path == "/healthz" and method == "GET":
                return self._send(200, {"ok": True, "service": "quorum-maintenance",
                                        "v": SCHEMA_VERSION})
            auth = self._auth(method, path, body)
            if auth is None:
                return
            principal, role = auth
            try:
                data = json.loads(body) if body else {}
                if not isinstance(data, dict):
                    raise ValueError
            except (json.JSONDecodeError, ValueError):
                return self._send(400, {"error": "body must be a JSON object"})
            parts = [s for s in path.split("/") if s]
            code, out = 404, {"error": "no such route"}
            if parts[:2] == ["api", "v1"]:
                rest = parts[2:]
                if method == "GET" and rest == ["status"]:
                    code, out = core.status()
                elif method == "GET" and rest == ["targets"]:
                    code, out = 200, {"targets": core.status()[1]["targets"]}
                elif method == "GET" and rest == ["proposals"]:
                    code, out = 200, {"proposals": list(
                        core.store.state["proposals"].values())}
                elif method == "GET" and rest == ["audit"]:
                    code, out = 200, {"audit": core.store.audit_tail(200)}
                elif method == "GET" and len(rest) == 2 and rest[0] == "proposals":
                    p = core.store.state["proposals"].get(rest[1])
                    code, out = (200, {"proposal": p,
                                       "tally": tally(cfg, p)}) if p \
                        else (404, {"error": "unknown proposal"})
                elif method == "POST" and rest == ["proposals"]:
                    if role == "readonly":
                        code, out = 403, {"error": "readonly principal"}
                    else:
                        code, out = core.propose(principal, role, data)
                elif method == "POST" and len(rest) == 3 and rest[0] == "proposals":
                    action = rest[2]
                    if action == "vote":
                        code, out = core.vote(principal, role, rest[1], data)
                    elif action == "failback":
                        code, out = core.failback(principal, role, rest[1], data)
                    elif action == "complete":
                        code, out = core.complete(principal, role, rest[1], data)
                    elif action == "cancel":
                        code, out = core.cancel(principal, role, rest[1])
                elif method == "POST" and rest == ["override"]:
                    code, out = core.override(principal, role, data)
            self._send(code, out)

        def do_GET(self):
            self._route("GET")

        def do_POST(self):
            self._route("POST")

    return Handler


def serve(cfg: Config) -> int:
    core = Maintenance(cfg)
    server = ThreadingHTTPServer((cfg.bind, cfg.port), make_handler(core))
    print(json.dumps({"event": "listening", "bind": cfg.bind,
                      "port": cfg.port,
                      "execute_enabled": cfg.execute_enabled}))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


# ------------------------------------------------------------------ CLI client
class Client:
    def __init__(self, base: str, principal: str, key: bytes):
        self.base = base.rstrip("/")
        self.principal = principal
        self.key = key

    def call(self, method: str, path: str,
             body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        data = canonical(body) if body is not None else b""
        ts, nonce = int(now()), secrets.token_hex(16)
        req = urllib.request.Request(
            self.base + path, data=data if method == "POST" else None,
            method=method, headers={
                "Content-Type": "application/json",
                "X-Quorum-Principal": self.principal,
                "X-Quorum-Timestamp": str(ts),
                "X-Quorum-Nonce": nonce,
                "X-Quorum-Signature": sign_request(
                    self.key, method, path, data, ts, nonce)})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read() or b"{}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", default="/etc/quorum-maintenance/config.json")
    parser.add_argument("--url", default=os.environ.get(
        "QUORUMCTL_URL", "http://127.0.0.1:8792"))
    parser.add_argument("--principal", default=os.environ.get(
        "QUORUMCTL_PRINCIPAL", "operator"))
    parser.add_argument("--key-file", default=os.environ.get("QUORUMCTL_KEY_FILE"))
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve", help="run the sidecar API (LAN/tailnet bind)")
    sub.add_parser("keygen", help="print a new hex key (store 0600, never commit)")
    sub.add_parser("status")
    sub.add_parser("targets")
    sub.add_parser("audit")
    p = sub.add_parser("propose", help="propose maintenance (dry-run default)")
    p.add_argument("target")
    p.add_argument("--kind", default="maintenance", choices=sorted(KINDS))
    p.add_argument("--reason", required=True)
    p.add_argument("--ttl", type=int, default=900)
    p.add_argument("--execute", action="store_true",
                   help="request real actuation (operator + votable target + "
                        "server execute_enabled still required)")
    p = sub.add_parser("vote")
    p.add_argument("proposal_id")
    p.add_argument("decision", choices=("approve", "reject", "abstain"))
    p.add_argument("--voter", help="defaults to --principal")
    p.add_argument("--reason", default="")
    for name in ("show", "cancel", "complete"):
        p = sub.add_parser(name)
        p.add_argument("proposal_id")
    p = sub.add_parser("failback", help="request failback vote for a proposal")
    p.add_argument("proposal_id")
    p.add_argument("--reason", default="")
    p.add_argument("--execute", action="store_true")
    p = sub.add_parser("override", help="operator override with fencing epoch")
    p.add_argument("action", choices=("force_approve", "force_reject",
                                       "hold", "release_hold"))
    p.add_argument("--proposal-id")
    p.add_argument("--fence-epoch", type=int, required=True,
                   help="current epoch from `quorumctl status`")
    p.add_argument("--reason", required=True)
    p = sub.add_parser("verify-audit")
    p.add_argument("path")
    args = parser.parse_args(argv)

    if args.command == "keygen":
        key, _ = keygen()
        print(key)
        print("# store in a mode-0600 file or secret store; never commit",
              file=sys.stderr)
        return 0
    if args.command == "serve":
        return serve(Config.load(Path(args.config)))
    if args.command == "verify-audit":
        ok, n, msg = verify_audit_chain(Path(args.path))
        print(json.dumps({"ok": ok, "records": n, "detail": msg}))
        return 0 if ok else 1

    client = Client(args.url, args.principal, load_key(args.key_file))
    routes = {
        "status": ("GET", "/api/v1/status", None),
        "targets": ("GET", "/api/v1/targets", None),
        "audit": ("GET", "/api/v1/audit", None),
    }
    if args.command in routes:
        method, path, body = routes[args.command]
        code, out = client.call(method, path, body)
    elif args.command == "propose":
        code, out = client.call("POST", "/api/v1/proposals", {
            "target": args.target, "kind": args.kind, "reason": args.reason,
            "ttl_seconds": args.ttl, "execute": args.execute})
    elif args.command == "vote":
        code, out = client.call(
            "POST", f"/api/v1/proposals/{args.proposal_id}/vote",
            {"decision": args.decision, "reason": args.reason,
             **({"voter": args.voter} if args.voter else {})})
    elif args.command == "show":
        code, out = client.call("GET", f"/api/v1/proposals/{args.proposal_id}")
    elif args.command in ("cancel", "complete"):
        code, out = client.call(
            "POST", f"/api/v1/proposals/{args.proposal_id}/{args.command}", {})
    elif args.command == "failback":
        code, out = client.call(
            "POST", f"/api/v1/proposals/{args.proposal_id}/failback",
            {"reason": args.reason, "execute": args.execute})
    elif args.command == "override":
        code, out = client.call("POST", "/api/v1/override", {
            "action": args.action, "proposal_id": args.proposal_id,
            "fence_epoch": args.fence_epoch, "reason": args.reason})
    else:
        return 2
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if code < 300 else 1


if __name__ == "__main__":
    raise SystemExit(main())
