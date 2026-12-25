# Quorum witness

Gossip-based quorum witness for majority-gated failover. Every observer
probes targets, signs observations with Ed25519, and disseminates them
with HashiCorp memberlist (SWIM gossip). There is no central aggregator:
each observer merges signed observations and computes the same weighted
verdict locally. No majority means hold; the current primary stays primary.

## Weights

- `observer`: 3
- `server`: 2
- `client`: 1, LAN-only abstention off the home network
- `witness`: 0.5, lightweight ESP32 observation source (see below)
- `operator`: 0, maintenance-override identity only; never probes or votes

Weights, class, and failure domain come from the local registry, never
from the wire. A remote-only down majority can be vetoed by fresh LAN
up votes; a LAN server down vote lets weights decide. Witness and
client down votes do not count as LAN server down votes.

## ESP32 witness

ESP32 devices are not memberlist members. The ESPHome external
component in `esp32-witness/` sends one compact HMAC-SHA256-authenticated
UDP packet to LAN observers. A receiving observer verifies the MAC,
source subnet, and boot/sequence replay guard, then relays each target
result as a relay-signed gossip envelope with the witness identity and
weight 0.5. Capture-mode or heap-guard-failed packets abstain.

Budgets for the reference ESP32-PICO-D4 build: flash increase at most
32 KB target (64 KB hard stop), static RAM at most 1 KB, steady heap at
most 4 KB, one UDP socket, staggered nonblocking TCP probes.

## Run

- Observer: `observer/` Go module; see `examples/observer.json`
- Container: `compose.observer.yml`, `Dockerfile`
- systemd: `systemd/quorum-observer.service`
- Dashboard/status/decision: each observer, port 8790 by default
- ESP32 witness ingestion: `esp32_witness.bind` UDP, port 8791 in the
  example; device HMAC keys are secrets and belong only in local config

## Tests

`go test ./...` in `observer/`, including weighted quorum, LAN veto,
signed-observation tamper/replay, gossip convergence, dashboard weights,
ESP32 witness packet ingestion, and maintenance proposal/vote/expiry/
replay/conflict/no-majority/failback simulation.

## Planned maintenance and failback

Signed maintenance proposals, observer readiness votes (quorum majority,
standby sync fresh, fencing proven, no schedule conflict), approved
schedule state, an execution-trigger hook interface for a failover
coordinator, failure-verdict suppression during the window, and
member-back plus health-soak-gated failback proposals. No readiness
majority means hold/postpone. Operator override is planned-window only
and requires fencing proven. The feature is inert unless enabled in
config, readiness inputs fail closed, and the hook is dry-run unless
explicitly enabled. See `MAINTENANCE.md`.
