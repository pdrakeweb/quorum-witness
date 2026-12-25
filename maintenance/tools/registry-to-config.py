#!/usr/bin/env python3
"""Convert maintenance-targets.yaml (IaC registry) to sidecar config.json.
Requires PyYAML on the operator machine only; the sidecar itself is
stdlib-only. Actuation commands are NOT generated: add them per-target
by hand when flipping a target to votable after a drill."""
import argparse, json, sys
try:
    import yaml
except ImportError:
    sys.exit("PyYAML required on the operator machine: pip install pyyaml")
ap = argparse.ArgumentParser()
ap.add_argument("registry"); ap.add_argument("--bind", default="127.0.0.1")
ap.add_argument("--key-dir", default="/etc/quorum-maintenance")
a = ap.parse_args()
reg = yaml.safe_load(open(a.registry))
cfg = {
  "bind": a.bind, "port": reg.get("sidecar", {}).get("port", 8792),
  "state_path": "/var/lib/quorum-maintenance/state.json",
  "audit_path": reg.get("sidecar", {}).get("audit_path",
                        "/var/lib/quorum-maintenance/audit.jsonl"),
  "execute_enabled": bool(reg.get("sidecar", {}).get("execute_enabled", False)),
  "allow_cidrs": ["127.0.0.0/8", "192.168.0.0/16", "100.64.0.0/10"],
  "principals": {p["name"]: {"role": p["role"],
                             "key_file": f"{a.key_dir}/{p['name']}.key"}
                 for p in reg.get("principals", [])},
  "voters": {v["name"]: {"weight": v["weight"], "domain": v["domain"]}
             for v in reg.get("voters", [])},
  "targets": {t["name"]: {"scope": t["scope"], "host": t.get("host"),
                          "mode": t.get("mode", "report-only"),
                          "standby": t.get("standby", []),
                          "actuate_command": None, "failback_command": None}
              for t in reg.get("targets", [])},
  "rules": {**{"majority_fraction": 0.5, "min_voters": 2, "min_domains": 2,
               "default_ttl_seconds": 900, "max_ttl_seconds": 86400,
               "clock_skew_seconds": 120}, **reg.get("rules", {})},
  "rate_limit": {"max_proposals_per_requester_per_hour": 6,
                 "min_seconds_between_proposals_same_target": 300},
}
print(json.dumps(cfg, indent=2, sort_keys=True))
