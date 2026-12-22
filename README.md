# Quorum witness — gossip-based majority-gated failover

Many non-involved observers decide whether a host is actually down.
**No majority => no failover, no failback; the current primary stays primary.**

## Design

- Every observer probes the same targets (TCP / HTTP / DNS) every 30 s.
- Observations are signed with the observer's own Ed25519 key and
  disseminated with [HashiCorp memberlist](https://github.com/hashicorp/memberlist)
  (SWIM gossip): broadcast plus push/pull state sync. There is **no
  central aggregator** — each observer merges the signed observations it
  has received and independently computes the same weighted verdict.
- Gossip traffic is encrypted with a shared cluster key
  (memberlist `SecretKey`, AES-256).
- Domain, class and weight come from each observer's local registry,
  never from the wire. A voter cannot claim another failure domain or a
  higher weight. Private keys never leave their node; the registry
  carries public keys only.
- Every observer serves `/dashboard`, `/status`, `/decision?target=<name>`
  and `/healthz` (default port 8790 in the examples). The dashboard is
  chart/table-first: KPI cards, weighted target bars, vote-age bars vs
  TTL, voter/member tables, and a drop-voter simulator.

## Quorum rules (defaults)

- At least 3 fresh decisive voters (observation age ≤ 90 s)
- At least 2 failure domains among them
- Strict weighted majority (>50%) must agree down (failover) or up (failback)
- Majority must hold sustained 90 s
- Weights by class: `observer` 3, `server` 2, `client` 1 — a remote
  observer plus one server (5) outweighs a server plus a client (3)
- Client voters are LAN-only: off the home LAN they cast a fresh
  `unknown` abstention (visible, never decisive). The check uses the
  route source IP toward the LAN gateway, so a tailnet/VPN route to the
  same gateway does not count as being on the LAN.
- A fresh UP vote from a veto domain (e.g. `lan`) blocks a DOWN verdict
  unless a LAN server/observer also votes down — a remote observer alone
  seeing the LAN dark may be a router/WAN failure, not a host failure.
- Stale/sleeping voters abstain; abstentions never form a majority.
- Split vote, too few voters, partition: hold, primary stays.
- Quorum only *authorizes* a transition; fencing (primary proven
  stopped) is still required before any standby starts. Planned
  maintenance transitions can bypass quorum in the caller.

## Why gossip, not Raft

Failover needs weighted health *observations*, not a replicated log.
Raft voters are equal-weight and a sleeping voter hurts membership
quorum; gossip tolerates sleeping clients, carries per-observer
observations, and every node can answer decisions locally.

## Run

Per node:

```sh
observer keygen          # private key stays here; public key goes in every registry
observer cluster-keygen  # once; same cluster key in every config
```

Copy `examples/observer.json` to `observer.json`, fill in keys, registry,
targets and peers, then either:

```sh
docker compose -f compose.observer.yml up -d --build   # one per Docker host
# or, without Docker (Go 1.25+):
cd observer && go build -o observer . && ./observer run --config ../observer.json
# or systemd: systemd/quorum-observer.service
```

Host networking is used in the compose file so probes carry the host
source IP (the client LAN-only check depends on it) and gossip/dashboard
bind the addresses in the config. Gossip needs 7946 tcp+udp between
observers; keep it on a trusted network (LAN / tailnet), never public.

## Decision CLI (failover gate)

```sh
observer decision --url http://192.168.1.10:8790 --url http://192.168.1.11:8790 \
  --target app-host --require down
```

Exit 0 only if at least one observer reports the required sustained
majority and none reports the opposite. Exit 1 = hold, exit 2 = no
observer reachable (hold).

## Tests

```sh
cd observer && go test ./...
```

Weighted quorum, LAN veto, sustained/stale/split votes, Ed25519
tamper/replay/nonce-reuse rejection, LAN-only abstention, dashboard,
and a 3-node gossip convergence test with no aggregator.

## Peer dashboard links

- Set `dashboard_url` and `dashboard_label` in each observer config; the
  observer advertises them in gossip node metadata (a registry entry of
  the same name is the fallback for peers that do not advertise yet)
- Every dashboard header links to the dashboards of the observers
  currently participating in gossip, current node marked; gossip-member
  names link too. Only absolute http/https URLs without credentials are
  rendered, and a peer that leaves gossip drops out of the nav
