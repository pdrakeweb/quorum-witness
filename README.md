# Quorum witness — majority-gated failover

Gossip-based (HashiCorp memberlist) quorum observers. Every observer probes
the same targets, signs observations with Ed25519, and independently computes
the same weighted verdict. No majority => hold; current primary stays primary.

- Dashboard: `/dashboard` (chart/table-first, peer links)
- API: `/status`, `/decision?target=<name>`, `/maintenance`, `/healthz`
- Maintenance proposals/readiness votes/failback: see `MAINTENANCE.md`
- ESP32 lightweight witness: see `esp32-witness/README.md`

## History / replay (48h)

- Per-observer bounded ring, report-only; never feeds verdicts or execution
- Events: observation state changes, verdict transitions, maintenance
  proposals/readiness votes/member-back/executions/status transitions,
  gossip member join/leave, snapshots every 5 min (all decisions)
- Defaults: 48h retention, 50,000 events, 32 MiB cap, oldest dropped first
- Config: `"history": {"retention_hours":48,"max_events":50000,"max_bytes":33554432,"snapshot_seconds":300,"file":"/var/lib/quorum-witness/history.jsonl"}`
- UI: `/history` timeline scrubber (counts, hourly bars, replay at time)
- API: `/history/events?hours=48&target=<t>&type=<type>`, `/history/replay?at=<unix>`
- CLI: `observer history --url <base> --hours 48 [--target t] [--type verdict] [--at unix]`
- Rollback: set `history.enabled=false` or roll image back; ring file can be deleted

## Run

`docker compose -f compose.observer.yml up -d --build` with an
`observer.json` based on `examples/observer.json` (generate keys with
`observer keygen` / `observer cluster-keygen`).
