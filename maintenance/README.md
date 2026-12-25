# Quorum maintenance hooks + operator API

Every VM/container managed by cluster quorum can request
maintenance/failover; an operator drives it via API/CLI; a container
reports intent, gets a weighted quorum vote, failover happens, the
container updates, then a failback vote returns it. Shutdown and health
hooks let every votable system request to be failed away from.

- `quorumctl.py` — stdlib-only sidecar API + CLI. Dry-run default,
  HMAC-signed requests, LAN/tailnet only, hash-chained audit log,
  operator override with fencing epochs. Schema: `docs/maintenance-api.md`.
- `hooks/quorum-maintenance-hook.sh` — systemd pre-shutdown hook
  (bounded wait, never blocks shutdown), propose/failback/health modes.
- `hooks/compose-update.sh` — propose -> vote -> failover -> update ->
  failback vote wrapper for compose containers (dry-run default).
- `hooks/healthcheck_self_drain.py` — sustained-failure self-drain with
  hysteresis, cooldown, max/day, exponential backoff (flap suppression).
- `systemd/` — sidecar, pre-shutdown hook, healthcheck timer units.
- `install-hooks.sh` — per-host installer, dry-run default, report-only.
- `examples/` — scrubbed config + target registry example.

Safety: no majority = hold; actuation needs approved vote + operator
execute proposal + votable target + server `execute_enabled` (default
off). Report-only targets never actuate. Keys are per-principal hex in
mode-0600 files, never committed.

Quick start (dry-run, localhost):

```sh
cp examples/config.example.json /tmp/config.json   # adjust paths/keys
python3 quorumctl.py keygen > /tmp/operator.key && chmod 600 /tmp/operator.key
python3 quorumctl.py --config /tmp/config.json serve &
QUORUMCTL_KEY_FILE=/tmp/operator.key python3 quorumctl.py status
QUORUMCTL_KEY_FILE=/tmp/operator.key python3 quorumctl.py propose app-host \
  --reason "kernel update"          # dry-run proposal
```

Tests: `python3 -m unittest discover -s tests -v`
