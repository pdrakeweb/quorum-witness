# Maintenance proposal / vote / failback API (schema v1)

Chunk 4 expansion (2026-12-24). The observer-side signed proposal/vote
gossip is chunk 2; this document is the shared schema so the operator
API/CLI and per-VM/container hooks can be built and deployed in
dry-run/report-only mode before chunk 2 lands. The sidecar
(`quorumctl.py serve`) is tolerant: unknown fields in proposals/votes are
preserved, unknown vote decisions abstain, and Ed25519 `signature` /
`public_key` / `observation_ref` on a vote are stored verbatim for the
observer to verify. When chunk 2 lands, observer votes relay through
`POST /api/v1/proposals/<id>/vote` (operator-relayed or voter-signed)
with no schema change.

## Proposal

```json
{
  "v": 1,
  "id": "16-hex",
  "kind": "maintenance | failback | self_drain | override",
  "target": "registry target name (must exist)",
  "scope": "host | vm | container | service",
  "requester": "principal name",
  "reason": "free text, <=500 chars",
  "standby": ["standby target/host names from registry or request"],
  "dry_run": true,
  "state": "voting",
  "created_at": 0.0, "expires_at": 0.0,
  "epoch": 0,
  "window": null,
  "votes": []
}
```

States: `proposed -> voting -> approved|rejected|expired -> executing ->
active -> failback_proposed -> completed`, plus `overridden`, `cancelled`.
Failback is a new votable proposal of kind `failback` for the same target
(its own vote; the original is marked `failback_proposed`, then
`completed`). Expiry = hold: nothing moves on a stale or split vote.

## Vote

```json
{"voter": "registry voter", "decision": "approve|reject|abstain",
 "reason": "...", "ts": 0.0, "relayed_by": "principal",
 "signature": "optional base64 Ed25519 (chunk 2)",
 "public_key": "optional", "observation_ref": "optional"}
```

Tally: weighted by the voter registry (mirror of the observer registry:
server 2, observer 3, client 1, witness 0.5). Approved only when approve
weight > `majority_fraction` of total weight AND at least `min_voters`
distinct voters AND `min_domains` distinct domains have voted. Rejected
symmetrically. Otherwise still voting. Duplicate/unregistered votes never
count. No majority = hold.

## Transport auth (sidecar)

LAN/tailnet only. The server refuses a public bind (override env
`QUORUMCTL_ALLOW_PUBLIC_BIND=1`, not recommended), enforces a source CIDR
allowlist (default loopback + RFC1918 + tailnet CGNAT 100.64.0.0/10), and
requires every request (except `GET /healthz`) to be HMAC-SHA256 signed
with a per-principal key:

```
X-Quorum-Principal: <name>
X-Quorum-Timestamp: <unix seconds, within clock_skew_seconds>
X-Quorum-Nonce: <unique hex; replay rejected>
X-Quorum-Signature: hex HMAC-SHA256(key,
  METHOD \n PATH \n TIMESTAMP \n NONCE \n hex(sha256(body)))
```

Keys are hex in mode-0600 files or env vars, provisioned out-of-band,
never in a repo/Drive/chat. Roles: `operator` (execute proposals,
override, relay signed votes), `member` (propose/vote as self),
`voter`, `readonly`. Ed25519 remains the observer gossip signature;
HMAC is transport auth because the sidecar is stdlib-only Python.

## Endpoints

| Method | Path | Role | Notes |
|---|---|---|---|
| GET | `/healthz` | none | liveness only, no data |
| GET | `/api/v1/status` | any | epoch, hold, execute_enabled, voters, targets (commands stripped), open proposals |
| GET | `/api/v1/targets` | any | registry with standby mapping |
| GET | `/api/v1/proposals[/<id>]` | any | list / one + tally |
| GET | `/api/v1/audit` | any | last 200 hash-chained audit records |
| POST | `/api/v1/proposals` | member+ | `{target, kind, reason, ttl_seconds, execute}`; dry-run unless `execute:true` (operator + votable target) |
| POST | `/api/v1/proposals/<id>/vote` | member+ | `{decision, voter?, reason, signature?}` |
| POST | `/api/v1/proposals/<id>/failback` | member+ | creates failback proposal |
| POST | `/api/v1/proposals/<id>/complete` | member+ | close an active proposal |
| POST | `/api/v1/proposals/<id>/cancel` | requester/operator | voting proposals only |
| POST | `/api/v1/override` | operator | `{action: force_approve\|force_reject\|hold\|release_hold, proposal_id?, fence_epoch, reason}` |

## Actuation triple gate

An approved proposal actuates only when ALL hold: (1) proposal
`execute:true` by an operator, (2) target `mode: votable` with an
`actuate_command`/`failback_command` (typically `failoverctl.py
--execute ... --planned`), (3) sidecar config `execute_enabled: true`
(default false). Otherwise approval is recorded, state becomes `active`
(or `completed` for failback), and an `execution_skipped` audit record
says which gate was closed. Report-only targets (e.g. game servers,
native-sync DNS) can never execute.

## Override + fencing

`override` requires the operator role and `fence_epoch` equal to the
current epoch from `/api/v1/status`. Success increments the epoch, so a
stale operator/CLI cannot replay an override or act on a pre-override
view. Every override is audit-logged with reason.

## Audit

Append-only JSONL, each record `{ts, epoch, event, ..., prev_hash, hash}`
with `hash = sha256(canonical_json(record_without_hash))`. Verify with
`quorumctl verify-audit <path>`. Events: `proposal_created`, `vote_cast`,
`proposal_decided`, `proposal_expired`, `execution_started/finished/
failed/skipped`, `failback_requested`, `proposal_completed/cancelled`,
`operator_override`.

## Rate limits

Per-requester proposals/hour and minimum gap between proposals for the
same target (config `rate_limit`); one open proposal per target.
Healthcheck self-drain adds hysteresis on the client side (consecutive
failures, cooldown, max/day, exponential backoff) — see
`hooks/healthcheck_self_drain.py`.
