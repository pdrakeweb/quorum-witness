# quorum-witness

Signed health votes and weighted majority-gated failover. No majority =>
no failover, no failback; current primary stays primary.

## Weights

- `observer` (remote witness): 3
- `server` (always-on hosts): 2
- `client` (laptop/desktop): 1
- Remote observer + one server (5) outweighs server + client (3)
- Weight/class come from aggregator registry, never from the vote
- Client voters are LAN-only: off home LAN they abstain (`unknown`),
  including when reaching home only via a VPN/tailnet route

## Roles

- `witness.py voter --config voter.json` — probe, sign, POST votes
- `witness.py aggregator --config aggregator.json` — verify, evaluate,
  serve `/status`, `/decision?target=...`, `/dashboard`, `/healthz`
- `witness.py decision --aggregator URL --target X --require down`
- `witness.py keygen` — per-voter HMAC key

## Rules

- At least 3 fresh decisive voters, at least 2 failure domains
- Strict weighted majority, sustained 90 s
- LAN veto: remote-only-dark while LAN votes up holds; if a LAN
  server also votes down, weighted majority decides
- Stale/sleeping/off-LAN voters abstain; abstentions never form majority
- Quorum only authorizes; fencing still required before standby starts

Stdlib only, Python 3.11+. Examples in `examples/`, systemd units in
`systemd/`, voter container in `compose.voter.yml`.

Tests: `python3 -m unittest discover -s tests`
