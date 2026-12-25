# Planned maintenance proposals and failback

Gossip extension to the quorum observer. A signed proposal asks the
quorum to approve moving services from a target member to a preferred
standby ahead of a maintenance window. No majority => hold/postpone;
nothing executes.

## Safety defaults

- Inert unless `maintenance.enabled` is set in the observer config.
  Enable on all observers together, or verdicts will differ.
- Readiness inputs fail closed: no sync/fencing evidence, no ready vote.
- The execution hook is dry-run (recorded, not executed) unless
  `maintenance.hook_dry_run` is explicitly `false`.
- Rolling upgrade is safe: new observers still accept bare observation
  envelopes and bare-array push/pull state from older observers; older
  observers ignore the new wrapped messages.

## Flow

1. **Proposal** (`observer propose-maintenance`, or POST
   `/maintenance/propose`): signed Ed25519 by the proposer. Fields:
   kind (`maintenance`|`failback`), proposer, target, services,
   preferred standby, window start/end, epoch, nonce, issued/expiry,
   optional operator override + fencing-proven flag, reason.
   The window must start in the future (planned only), last at most
   7 days, and expiry cannot outlive the window.
2. **Readiness votes**: every observer/server voter gossips a signed
   vote each probe round. Ready requires all four checks:
   - quorum majority: target is majority-up sustained under the normal
     weighted rules (minimum fresh voters, minimum domains). The
     target must be a probed target, or this check can never pass;
   - standby sync fresh: `readiness_file` `standby_sync_ts` (or
     `standby_sync_file` mtime) within `standby_sync_max_age_seconds`;
   - fencing proven: `readiness_file` `fencing_proven` is true;
   - no conflict: no overlapping approved/earlier proposal for the
     same target or any shared service.
3. **Approval**: fresh readiness votes meet minimum voters/domains and
   ready weight is a strict majority of fresh decisive weight. The
   maintenance epoch advances to the proposal epoch. Approved state is
   a schedule, not an execution order.
4. **Execution trigger**: at `window_start - execute_lead_seconds`
   (default 900 s) the designated executor — the preferred standby
   voter — re-checks the fresh readiness majority, then fires the hook
   command once. No fresh majority, or the window start passes first:
   postponed, never executed late. The executor gossips a signed
   execution report so completion converges.
5. **Maintenance state**: from trigger time through window end (and
   while awaiting member-back) the target's failure verdict is
   suppressed (`maintenance_hold`, failover/failback not eligible).
   Planned movement never looks like an unplanned failure.
6. **Member-back + failback**: the returning member (or proposer /
   operator) signs a member-back report with `healthy_since`. A
   failback proposal (higher epoch, naming the parent) is accepted
   only after that report; readiness additionally requires the health
   soak (`health_soak_seconds`, default 600) to elapse and the target
   to be majority-up sustained. Approval and execution mirror steps
   3–4 with direction `failback`. Completion sets the completed epoch;
   proposals at or below it are rejected as replays.

## Operator override

An override proposal approves without a readiness majority, but only
when all of these hold: proposer is in `maintenance.override_voters`,
kind is `maintenance` (planned only, never failback or unplanned
failover), the window is in the future, and `fencing_proven` is true.
Schedule conflicts still block it, and execution still goes through
the same executor/hook path ahead of the window.

## Hook interface (failover coordinator)

`maintenance.hook_command` is an argv array executed by the executor
observer only. Placeholders: `{direction}` (`failover`|`failback`),
`{target}`, `{standby}`, `{proposal_id}`, `{epoch}`, `{services}`
(comma-joined), `{reason}`. With `hook_append_services`, each service
is also appended as `--service <name>`. Environment:
`MAINTENANCE_PROPOSAL_ID`, `MAINTENANCE_DIRECTION`,
`MAINTENANCE_TARGET`, `MAINTENANCE_STANDBY`, `MAINTENANCE_SERVICES`,
`MAINTENANCE_EPOCH`, `MAINTENANCE_WINDOW_START`,
`MAINTENANCE_WINDOW_END`, `MAINTENANCE_OVERRIDE`,
`MAINTENANCE_FENCING_PROVEN`.

Example (dry-run until `hook_dry_run` is set false):

```json
"maintenance": {
  "enabled": true,
  "override_voters": ["operator"],
  "execute_lead_seconds": 900,
  "health_soak_seconds": 600,
  "standby_sync_max_age_seconds": 900,
  "readiness_file": "/etc/quorum-witness/readiness.json",
  "state_file": "/var/lib/quorum-witness/maintenance-state.json",
  "hook_command": ["failoverctl.py", "--config", "/etc/failover/config.json",
                   "--execute", "{direction}", "--planned",
                   "--reason", "{reason}"],
  "hook_append_services": true,
  "hook_dry_run": true
}
```

The sync/fencing tooling owns `readiness_file`:
`{"standby_sync_ts": <unix>, "fencing_proven": true}`. It must only
set `fencing_proven` after fencing has actually been proven (drill or
fence-proof hook), and must refresh `standby_sync_ts` only on a
successful sync.

`state_file` persists proposals/votes/reports/epoch across restarts
(needs a writable volume; the compose example is read-only by
default). Without it, state re-syncs from peers via push/pull, but a
simultaneous restart of every observer loses the schedule.

## API and CLI

- `GET /maintenance` — epoch, completed epoch, proposal views.
- `POST /maintenance/propose|vote|member-back` — signed JSON; the
  Ed25519 signature is the authentication. 202 accepted, 409 rejected
  (invalid, stale, replayed, conflicting, expired).
- `GET /status` includes `maintenance` views and `maintenance_epoch`;
  `GET /decision` reports `maintenance_hold` while suppressed.
- Dashboard shows a Maintenance card: kind/target, status, window,
  ready-weight bar, ready/total votes.
- CLI: `observer propose-maintenance --config observer.json --target
  host-a --standby host-b --service svc --start <RFC3339> --end
  <RFC3339> --epoch N [--url http://observer:8790]`,
  `observer member-back --config observer.json --proposal <id>
  [--url ...]`, `observer maintenance --url http://observer:8790`.
  Epoch must exceed the completed epoch shown by `/maintenance`.

## Statuses

`proposed` -> `approved_scheduled` -> `trigger_due` -> `executing` ->
`maintenance_active` -> `awaiting_member_back` -> (failback proposal)
-> `completed`. Failure exits: `expired`, `postponed` (no majority or
missed trigger), `execution_failed`.
