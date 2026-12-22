#!/usr/bin/env python3
"""Homelab quorum witness: signed health votes, majority-gated failover.

Roles:
  voter       probe targets, sign votes, POST them to aggregator(s)
  aggregator  verify votes, evaluate quorum, publish decisions over HTTP
  decision    query an aggregator; exit 0 only if the requested verdict holds
  probe-once  run probes once and print votes (no signing key needed)
  keygen      generate a per-voter HMAC key

Safety model (Dec 2026):
  - No majority => NO failover and NO failback. Current primary stays primary.
  - Stale voters abstain; they never count toward a majority.
  - Quorum only *authorizes* a transition. Fencing (primary proven stopped)
    is still required by failoverctl before any standby starts.
  - Planned/maintenance transitions bypass quorum via failoverctl --planned.

Votes are HMAC-SHA256 signed with a per-voter key over canonical JSON,
transported over the tailnet (WireGuard node identity is the outer layer).
Stdlib only, Python 3.11+.
"""
from __future__ import annotations

import argparse
import ipaddress
import hashlib
import hmac
import json
import os
import secrets
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

VERSION = 1

# Weighted quorum (Dec 2026): remote observer + one server must
# outweigh one server + one client. 3+2=5 > 2+1=3. Client voters
# (laptop/desktop clients) are lowest; they also abstain off the home LAN.
CLASS_WEIGHTS = {"observer": 3, "server": 2, "client": 1}


def voter_weight(entry: dict) -> int:
    if entry.get("weight") is not None:
        return max(1, int(entry["weight"]))
    return CLASS_WEIGHTS.get(entry.get("class", "server"), 1)


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sign(key_hex: str, payload: dict) -> str:
    return hmac.new(bytes.fromhex(key_hex), canonical(payload), hashlib.sha256).hexdigest()


def verify(key_hex: str, payload: dict, signature: str) -> bool:
    return hmac.compare_digest(sign(key_hex, payload), signature or "")


# ---------------------------------------------------------------- probes

def probe_tcp(host: str, port: int, timeout: float) -> tuple[str, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "up", "tcp connect ok"
    except OSError as exc:
        return "down", f"tcp: {exc.__class__.__name__}"


def probe_http(url: str, timeout: float, expect_status: list[int],
               insecure: bool = False) -> tuple[str, str]:
    ctx = ssl._create_unverified_context() if insecure else None
    req = urllib.request.Request(url, headers={"User-Agent": "quorum-witness/1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            code = resp.status
    except urllib.error.HTTPError as exc:
        code = exc.code
    except Exception as exc:  # connection refused, timeout, TLS, DNS
        return "down", f"http: {exc.__class__.__name__}"
    if code in expect_status:
        return "up", f"http {code}"
    return "down", f"http {code} not in {expect_status}"


def probe_dns(server: str, timeout: float, qname: str = "example.com") -> tuple[str, str]:
    """Minimal DNS A query; up if a response with rcode 0/3 arrives."""
    tid = secrets.randbits(16)
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode() for p in qname.split(".")) + b"\x00"
    packet = header + q + struct.pack(">HH", 1, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (server, 53))
        data, _ = sock.recvfrom(2048)
    except OSError as exc:
        return "down", f"dns: {exc.__class__.__name__}"
    finally:
        sock.close()
    if len(data) < 12 or struct.unpack(">H", data[:2])[0] != tid:
        return "unknown", "dns: bad response"
    rcode = data[3] & 0x0F
    return ("up", f"dns rcode {rcode}") if rcode in (0, 3) else ("down", f"dns rcode {rcode}")


def run_probe(probe: dict) -> tuple[str, str, int]:
    started = time.time()
    kind = probe.get("type", "tcp")
    timeout = float(probe.get("timeout_seconds", 3))
    if kind == "tcp":
        state, detail = probe_tcp(probe["host"], int(probe["port"]), timeout)
    elif kind == "http":
        state, detail = probe_http(probe["url"], timeout,
                                   probe.get("expect_status", [200]),
                                   bool(probe.get("insecure", False)))
    elif kind == "dns":
        state, detail = probe_dns(probe["host"], timeout, probe.get("qname", "example.com"))
    else:
        state, detail = "unknown", f"unknown probe type {kind}"
    return state, detail, int((time.time() - started) * 1000)


def probe_target(target: dict) -> tuple[str, str, int]:
    """All probes must pass for up; any down => down; else unknown."""
    states, details, latency = [], [], 0
    for probe in target.get("probes", []):
        state, detail, ms = run_probe(probe)
        states.append(state)
        details.append(detail)
        latency = max(latency, ms)
    if states and all(s == "up" for s in states):
        return "up", "; ".join(details), latency
    if any(s == "down" for s in states):
        return "down", "; ".join(details), latency
    return "unknown", "; ".join(details) or "no probes", latency


# ---------------------------------------------------------------- quorum

DEFAULT_RULES = {
    "min_fresh_voters": 3,       # decisive fresh votes required
    "min_domains": 2,            # distinct failure domains among decisive votes
    "majority_fraction": 0.5,    # strictly greater than this fraction
    "vote_ttl_seconds": 90,      # older votes abstain
    "sustained_seconds": 90,     # majority must hold this long
    "veto_domains": [],          # fresh UP vote from these domains blocks DOWN
}


def evaluate(votes: list[dict], rules: dict, now: float,
             majority_since: float | None, majority_state: str | None) -> dict:
    """Pure quorum evaluation for one target.

    votes: latest vote per voter [{voter,domain,state,ts}].
    Returns decision dict. failover_eligible / failback_eligible are only
    true on a sustained strict majority; anything else is hold.
    """
    ttl = rules["vote_ttl_seconds"]
    fresh = [v for v in votes if now - float(v["ts"]) <= ttl]
    decisive = [v for v in fresh if v["state"] in ("up", "down")]
    up = [v for v in decisive if v["state"] == "up"]
    down = [v for v in decisive if v["state"] == "down"]
    domains = sorted({v["domain"] for v in decisive})
    up_weight = sum(int(v.get("weight", 1)) for v in up)
    down_weight = sum(int(v.get("weight", 1)) for v in down)
    reasons: list[str] = []

    verdict = "hold_no_quorum"
    majority: str | None = None
    if len(decisive) < rules["min_fresh_voters"]:
        reasons.append(f"only {len(decisive)} fresh decisive voters "
                       f"(need {rules['min_fresh_voters']}); abstentions do not count")
    elif len(domains) < rules["min_domains"]:
        reasons.append(f"only {len(domains)} failure domain(s) {domains} "
                       f"(need {rules['min_domains']})")
    else:
        up_weight = sum(int(v.get("weight", 1)) for v in up)
        down_weight = sum(int(v.get("weight", 1)) for v in down)
        total_weight = up_weight + down_weight
        frac_down = down_weight / total_weight if total_weight else 0
        frac_up = up_weight / total_weight if total_weight else 0
        if frac_down > rules["majority_fraction"]:
            # LAN veto purpose: OCI alone seeing LAN dark (subnet-router/WAN
            # failure) while LAN sees host up. If a LAN server/observer also
            # votes down, LAN is not unanimous; weighted majority decides.
            veto = [v for v in up if v["domain"] in rules.get("veto_domains", [])]
            lan_server_down = [v for v in down
                               if v["domain"] in rules.get("veto_domains", [])
                               and v.get("class", "server") != "client"]
            if veto and not lan_server_down:
                reasons.append(f"down majority vetoed by UP vote(s) from "
                               f"{sorted({v['voter'] for v in veto})} in veto domain")
            else:
                majority = "down"
        elif frac_up > rules["majority_fraction"]:
            majority = "up"
        else:
            reasons.append(f"no weighted majority: {down_weight} down / {up_weight} up "
                           f"of {total_weight} weight; current primary stays primary")

    sustained = False
    if majority:
        if majority_state == majority and majority_since is not None:
            sustained = (now - majority_since) >= rules["sustained_seconds"]
            if not sustained:
                reasons.append(f"{majority} majority held {int(now - majority_since)}s "
                               f"(need {rules['sustained_seconds']}s sustained)")
        else:
            reasons.append(f"{majority} majority just formed; sustained timer started")
        verdict = f"majority_{majority}" + ("_sustained" if sustained else "_forming")

    return {
        "verdict": verdict,
        "majority": majority,
        "sustained": sustained,
        "failover_eligible": majority == "down" and sustained,
        "failback_eligible": majority == "up" and sustained,
        "fresh_voters": len(fresh),
        "decisive_voters": len(decisive),
        "up_votes": len(up),
        "down_votes": len(down),
        "up_weight": up_weight,
        "down_weight": down_weight,
        "total_weight": up_weight + down_weight,
        "domains": domains,
        "voters": [{"voter": v["voter"], "domain": v["domain"],
                    "class": v.get("class", "server"),
                    "weight": int(v.get("weight", 1)),
                    "state": v["state"], "age_seconds": int(now - float(v["ts"]))}
                   for v in sorted(fresh, key=lambda x: x["voter"])],
        "reasons": reasons,
    }


# ---------------------------------------------------------------- aggregator

class Aggregator:
    def __init__(self, config: dict):
        self.config = config
        self.registry: dict[str, dict] = config.get("voters", {})
        self.targets: dict[str, dict] = config.get("targets", {})
        self.rules = {**DEFAULT_RULES, **config.get("rules", {})}
        self.votes: dict[str, dict[str, dict]] = {}   # target -> voter -> vote
        self.nonces: dict[str, float] = {}
        self.majority_since: dict[str, float | None] = {}
        self.majority_state: dict[str, str | None] = {}
        self.epoch = 0
        self.lock = threading.Lock()
        self.state_path = config.get("state_path")
        self._load_state()

    def _load_state(self) -> None:
        if self.state_path and Path(self.state_path).exists():
            try:
                saved = json.loads(Path(self.state_path).read_text())
                self.epoch = int(saved.get("epoch", 0))
            except Exception:
                pass

    def _save_state(self) -> None:
        if not self.state_path:
            return
        path = Path(self.state_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"epoch": self.epoch}) + "\n")
        os.chmod(tmp, 0o600)
        tmp.replace(path)

    def accept_vote(self, envelope: dict) -> tuple[bool, str]:
        payload = envelope.get("payload") or {}
        voter = payload.get("voter", "")
        entry = self.registry.get(voter)
        if not entry:
            return False, "unknown voter"
        if not verify(entry["key"], payload, envelope.get("signature", "")):
            return False, "bad signature"
        now = time.time()
        ts = float(payload.get("ts", 0))
        if abs(now - ts) > self.rules["vote_ttl_seconds"]:
            return False, "stale or future vote"
        nonce = f"{voter}:{payload.get('nonce', '')}"
        with self.lock:
            if nonce in self.nonces:
                return False, "replayed nonce"
            self.nonces[nonce] = now
            self.nonces = {k: v for k, v in self.nonces.items()
                           if now - v <= self.rules["vote_ttl_seconds"] * 2}
            target = payload.get("target", "")
            if target not in self.targets:
                return False, "unknown target"
            # Domain comes from the registry, never from the vote itself:
            # a voter cannot claim to be in another failure domain.
            vote = {"voter": voter, "domain": entry["domain"],
                    "class": entry.get("class", "server"),
                    "weight": voter_weight(entry),
                    "state": payload.get("state", "unknown"), "ts": ts,
                    "detail": payload.get("detail", "")[:200]}
            self.votes.setdefault(target, {})[voter] = vote
        return True, "accepted"

    def decision(self, target: str) -> dict:
        now = time.time()
        with self.lock:
            votes = list(self.votes.get(target, {}).values())
            rules = {**self.rules,
                     **self.targets.get(target, {}).get("rules", {})}
            result = evaluate(votes, rules, now,
                              self.majority_since.get(target),
                              self.majority_state.get(target))
            majority = result["majority"]
            if majority != self.majority_state.get(target):
                self.majority_state[target] = majority
                self.majority_since[target] = now if majority else None
                self.epoch += 1
                self._save_state()
                # Re-evaluate so sustained timing uses the new start.
                result = evaluate(votes, rules, now,
                                  self.majority_since.get(target),
                                  self.majority_state.get(target))
            result.update({"target": target, "epoch": self.epoch,
                           "evaluated_at": now})
            return result

    def status(self) -> dict:
        return {"epoch": self.epoch,
                "targets": {t: self.decision(t) for t in self.targets},
                "registered_voters": sorted(self.registry)}


def render_dashboard(status: dict) -> str:
    """Minimal chart/table dashboard: weighted votes per target."""
    rows = []
    for name, d in sorted(status.get("targets", {}).items()):
        total = max(1, d.get("total_weight", 0))
        up_pct = round(100 * d.get("up_weight", 0) / total)
        voters = ", ".join(
            f"{v['voter']}({v.get('class','server')}/{v.get('weight',1)}:{v['state']})"
            for v in d.get("voters", []))
        rows.append(
            f"<tr><td>{name}</td><td>{d['verdict']}</td>"
            f"<td><div style='background:#c33;height:14px;width:220px'>"
            f"<div style='background:#2a2;height:14px;width:{up_pct}%'></div></div></td>"
            f"<td>up {d.get('up_weight',0)} / down {d.get('down_weight',0)}"
            f" of {d.get('total_weight',0)}</td><td>{voters}</td></tr>")
    return ("<!doctype html><title>Quorum</title>"
            "<meta http-equiv='refresh' content='15'>"
            "<h1>Quorum</h1><p>Weights: observer 3, server 2, client 1 "
            "(clients abstain off home LAN)</p>"
            "<table border=1 cellspacing=0 cellpadding=6>"
            "<tr><th>Target</th><th>Verdict</th><th>Up weight</th>"
            "<th>Weight</th><th>Voters</th></tr>" + "".join(rows) +
            "</table>")


def serve_aggregator(config: dict) -> int:
    agg = Aggregator(config)
    bind = config.get("bind", "127.0.0.1")
    port = int(config.get("port", 8790))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # quiet; decisions are the log
            pass

        def _json(self, code: int, obj: dict) -> None:
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path in ("/", "/dashboard"):
                body = render_dashboard(agg.status()).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/healthz":
                return self._json(200, {"ok": True, "epoch": agg.epoch})
            if self.path == "/status":
                return self._json(200, agg.status())
            if self.path.startswith("/decision"):
                from urllib.parse import urlparse, parse_qs
                target = parse_qs(urlparse(self.path).query).get("target", [""])[0]
                if target not in agg.targets:
                    return self._json(404, {"error": "unknown target"})
                return self._json(200, agg.decision(target))
            return self._json(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/vote":
                return self._json(404, {"error": "not found"})
            try:
                length = int(self.headers.get("Content-Length", 0))
                envelope = json.loads(self.rfile.read(length))
            except Exception:
                return self._json(400, {"error": "bad json"})
            ok, why = agg.accept_vote(envelope)
            return self._json(200 if ok else 403, {"accepted": ok, "reason": why})

    server = ThreadingHTTPServer((bind, port), Handler)
    print(f"aggregator listening on {bind}:{port} epoch={agg.epoch}", flush=True)
    server.serve_forever()
    return 0


# ---------------------------------------------------------------- voter

def route_source_ip(gateway: str) -> str | None:
    """Source IP the OS would use toward gateway (no packet sent for UDP)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect((gateway, 53))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def on_home_lan(config: dict, source_ip: str | None = None) -> bool:
    """Client voters vote only on home LAN, abstain elsewhere.

    Source-IP check distinguishes physical LAN from tailnet route to the
    same gateway: off-LAN source is a tailnet/public/other address, not
    in home_subnets.
    """
    if source_ip is None:
        source_ip = route_source_ip(config.get("lan_gateway", "192.168.1.1"))
    if not source_ip:
        return False
    try:
        addr = ipaddress.ip_address(source_ip)
    except ValueError:
        return False
    return any(addr in ipaddress.ip_network(net)
               for net in config.get("home_subnets", ["192.168.1.0/24"]))


def cast_votes(config: dict) -> list[dict]:
    votes = []
    lan_only = bool(config.get("lan_only")) or config.get("class") == "client"
    off_lan = lan_only and not on_home_lan(config)
    for name, target in config.get("targets", {}).items():
        if off_lan:
            state, detail, latency = "unknown", "off home LAN; abstaining", 0
        else:
            state, detail, latency = probe_target(target)
        payload = {"v": VERSION, "voter": config["voter"], "target": name,
                   "state": state, "detail": detail, "latency_ms": latency,
                   "ts": time.time(), "nonce": secrets.token_hex(8)}
        votes.append({"payload": payload,
                      "signature": sign(config["key"], payload)})
    return votes


def run_voter(config: dict, once: bool = False) -> int:
    interval = int(config.get("interval_seconds", 30))
    aggregators = config.get("aggregators", [])
    while True:
        for envelope in cast_votes(config):
            p = envelope["payload"]
            print(f"vote {p['voter']} {p['target']}={p['state']} ({p['detail']})",
                  flush=True)
            for url in aggregators:
                try:
                    req = urllib.request.Request(
                        url.rstrip("/") + "/vote",
                        data=json.dumps(envelope).encode(),
                        headers={"Content-Type": "application/json"})
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        print(f"  -> {url} {resp.status}", flush=True)
                except Exception as exc:
                    print(f"  -> {url} FAILED {exc.__class__.__name__}", flush=True)
        if once:
            return 0
        time.sleep(interval)


# ---------------------------------------------------------------- cli

def load_config(path: str) -> dict:
    return json.loads(Path(path).read_text())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("voter", "aggregator", "probe-once"):
        p = sub.add_parser(name)
        p.add_argument("--config", required=True)
        if name == "voter":
            p.add_argument("--once", action="store_true")
    sub.add_parser("keygen")
    p = sub.add_parser("decision")
    p.add_argument("--aggregator", required=True, help="base URL, e.g. http://100.64.0.10:8790")
    p.add_argument("--target", required=True)
    p.add_argument("--require", choices=("down", "up"), required=True,
                   help="down = failover-eligible, up = failback-eligible")
    args = parser.parse_args(argv)

    if args.command == "keygen":
        print(secrets.token_hex(32))
        return 0
    if args.command == "decision":
        url = f"{args.aggregator.rstrip('/')}/decision?target={args.target}"
        try:
            with urllib.request.urlopen(url, timeout=10) as resp:
                decision = json.loads(resp.read())
        except Exception as exc:
            print(f"quorum decision unavailable ({exc.__class__.__name__}); "
                  "no majority proven, current primary stays primary")
            return 2
        print(json.dumps(decision, indent=2, sort_keys=True))
        eligible = (decision["failover_eligible"] if args.require == "down"
                    else decision["failback_eligible"])
        return 0 if eligible else 1
    config = load_config(args.config)
    if args.command == "aggregator":
        return serve_aggregator(config)
    if args.command == "voter":
        return run_voter(config, once=args.once)
    if args.command == "probe-once":
        for name, target in config.get("targets", {}).items():
            state, detail, latency = probe_target(target)
            print(f"{name}: {state} ({detail}, {latency}ms)")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
