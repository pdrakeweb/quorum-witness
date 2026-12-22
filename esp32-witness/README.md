# ESP32 quorum witness (QWIT v1)

Low-weight signed-UDP witness for dual-mode ESP32 proxy/capture devices.
Reference board class: M5Stack ATOM Lite, ESP32-PICO-D4, 4 MB flash,
520 KB SRAM, no PSRAM. The witness is a minor voter by design: it adds
an independent vantage point, never decides alone, and abstains
whenever witnessing could disturb the device's primary roles.

| File | Purpose |
|---|---|
| `components/quorum_witness/__init__.py` | ESPHome external component schema/codegen |
| `components/quorum_witness/quorum_witness.h/.cpp` | Firmware component (lwIP sockets, nonblocking) |
| `example-overlay.yaml` | Generic proxy-image overlay (192.168.1.x examples) |
| `tools/qwit.py` | Host reference encoder/decoder + UDP bench receiver |
| `tests/test_qwit.py` | Protocol tests, pinned byte-exact test vector |

## Roles and abstention

- **Proxy image**: include the overlay. Every `interval` (default 30 s)
  the component TCP-probes each target one at a time (nonblocking
  connect, `probe_gap` stagger, `probe_timeout` cap), then sends one
  signed UDP packet to each of up to 3 destinations.
- **Capture image**: do not include the component. Capture abstains by
  absence. If one config file serves both images, set
  `capture_mode: true` (or a lambda): explicit abstain packets are sent
  and no probes run. `enabled: false` (or lambda) is complete silence:
  no packet, no probes, no sockets held.
- **Heap guard**: if the largest free internal block is below
  `heap_guard_threshold` (default 16384 B) at cycle start or mid-cycle,
  probing stops and an abstain packet (`heap_guard_ok=0`, remaining
  targets unknown) is sent instead.
- **OTA**: while an OTA update is started/in progress (ESPHome global
  OTA state listener, when the `ota` component is present), probing
  aborts, sockets close, and nothing is sent. First cycle after OTA
  ends is deferred 10 s.
- **API reconnect**: for 5 s after any API client connect/disconnect
  transition, cycles are deferred; a transition mid-cycle abandons
  that cycle silently. A gap is an abstention, never a down vote.
- **Wi-Fi down**: sockets close, nothing sent, retry 2 s after the
  link returns (plus the API-settle deferral).

A receiver must count a vote only when `capture_mode=0`,
`heap_guard_ok=1`, and the target state is up/down. Everything else is
an abstention. Receivers dedupe on `(device_id, boot_id, sequence)`,
tolerate sequence gaps, and treat stale packets as abstentions.

## Protocol v1

All integers little-endian. Max packet 512 B, max 8 targets.

| Offset | Field | Type |
|---|---|---|
| 0 | magic `QWIT` | 4 B |
| 4 | version = 1 | u8 |
| 5 | device_id_len | u8 |
| 6 | boot_id (random per boot, nonzero) | u32 |
| 10 | sequence (per packet built; gaps possible) | u32 |
| 14 | uptime_ms (`millis()`, wraps ~49.7 d) | u32 |
| 18 | heap_min_free (internal, low-water) | u32 |
| 22 | heap_largest_block (internal) | u32 |
| 26 | wifi_rssi | i8 |
| 27 | flags: bit0 capture_mode, bit1 heap_guard_ok | u8 |
| 28 | target_count | u8 |
| 29 | device_id | bytes |
| … | per target: name_len u8, state u8 (0 unknown, 1 up, 2 down), latency_ms u16 (up only, else 0), name bytes | |
| end-16 | HMAC-SHA256 truncated to 16 B over all preceding bytes | 16 B |

State meanings: **up** = TCP connect completed; **down** = connect
refused/errored or timed out; **unknown** = not probed this cycle
(abstain, DNS failure, local socket failure, heap guard). DNS failure
is never reported as down.

Key handling: `hmac_key: !secret quorum_witness_hmac_key`, 16–128
chars (use 32+ random). The key is never hardcoded in this repo and
never logged (length only, in `dump_config`). The compiled image
necessarily contains the key: **compiled binaries are secrets** —
never publish them, and rotate the key if one leaks. Signing uses
ESPHome's `hmac_sha256` helper (mbedtls on ESP-IDF < 6, PSA on ≥ 6),
auto-loaded by the component; no crypto API is called directly.

## Budgets

| Budget | Limit | Design accounting |
|---|---|---|
| Flash delta | ≤ 32 KB target, 64 KB hard | One component TU + `hmac_sha256`/`sha256` helpers; string config stays in flash literals. Helpers may already be linked by other components, making the true delta smaller. **Unverified until compiled** (see below). |
| Static RAM (.bss/.data) | ≤ 1 KB | ESPHome codegen allocates the component object in static storage, so `sizeof` is the budget: 368 B packet buffer (config-capped max packet, not the 512 B protocol max) + 8×36 B targets + 3×28 B destinations + 2×32 B lambda slots + scalars/base ≈ 0.9 KB estimated. Struct/member order is deliberate packing. **Unverified until compiled.** |
| Steady heap | ≤ 4 KB | One UDP PCB from the lwIP pool; one TCP probe PCB only during a connect; hostname resolution allocates once and is cached. No repeated allocation in steady state. |
| Sockets | 1 UDP + ≤ 1 TCP | UDP socket is created lazily, kept across cycles, closed on Wi-Fi loss/disable/OTA/send error. Probes are strictly one at a time. |
| Loop cost | Nonblocking | `loop()` does at most one zero-timeout `select` per iteration while a probe is in flight; enabled-lambda evaluation is cached at 1 Hz. |

Hostname targets/destinations resolve through blocking
`lwip_getaddrinfo`, cached on success, retried at most every 5 min on
failure. Prefer IPv4 literals (fast path: no DNS, no allocation) on
no-PSRAM boards.

## Integration into the dual-mode proxy image

1. Add the overlay to the **proxy** config only (see
   `example-overlay.yaml` header for `packages:` inclusion and the
   `external_components` path adjustment). Leave the capture config
   untouched.
2. Set a unique `device_id`, real destination observer addresses, and
   the target list (names must match what receivers expect).
3. Put the HMAC key in `secrets.yaml`; share it with receivers through
   the same channel as other voter keys, never in chat or git.
4. Optionally wire the runtime gates to the dual-mode component:
   `enabled: !lambda 'return id(dual_mode).is_proxy_mode();'`.
5. Receivers: verify HMAC, freshness, and dedupe; weight this witness
   as a low-weight client-class voter; honor the abstention rules
   above. `tools/qwit.py listen` is a bench receiver for bring-up.

## Preflight and OTA gates — no OTA without owner approval

This component ships **uncompiled and unflashed**. Nothing here
authorizes an OTA update or a serial flash.

- **No OTA/flash without explicit owner approval** naming the device,
  the image (proxy), and the recovery path. A successful compile is
  not approval.
- Before any approved flash: build proxy and capture images in
  isolated build directories; record size + SHA-256 per image; diff
  flash/static-RAM against the previous proxy image and check the
  budgets above; confirm the capture image is byte-identical to (or
  intentionally changed from) its previous build — this overlay must
  not alter it.
- Flash order for dual-slot devices: always-boot image first (USB),
  alternate image second (OTA), per the dual-mode design. Adding this
  component changes only the proxy image; do not reflash capture to
  "match".
- After an approved flash: verify the device reconnects, its primary
  role count recovers, witness packets arrive at a receiver with valid
  HMAC, and a fresh API connection succeeds while the primary session
  is live. Then re-check heap after 24 h (below).

## Heap verification

Flash fit is not verification. On device, with all primary roles
active, record before/after adding the witness:

| Metric | Gate (no-PSRAM) |
|---|---|
| Heap free, steady state | ≥ 40 KB |
| Heap min free after boot + 24 h | ≥ 20 KB (< 10 KB is a failure) |
| Largest free block | Report; gap vs heap free = fragmentation |
| Flash vs OTA partition | Warn > 75%, stop > 85% |

The witness packet itself carries `heap_min_free` and
`heap_largest_block` every interval, so receivers can trend them and
alert on a ratcheting low-water mark. If gates fail, cut in order:
debug/logging extras, fallback AP, web server, diagnostic entities,
then this witness — it is the lowest-value role on the device.

## Host-side checks

```sh
python3 -m unittest discover -s tests -v        # protocol + vector
QWIT_KEY=... python3 tools/qwit.py listen --port 8791
QWIT_KEY=... python3 tools/qwit.py decode --hex <packet hex>
```

## Unverified until compiled on the target toolchain

- Flash/static-RAM deltas (budget table is accounting, not measurement).
- ESPHome version drift: `hmac_sha256` helper API, global OTA state
  listener (`request_ota_state_listeners`), `USE_API` /
  `api::global_api_server`, `wifi::global_wifi_component->get_rssi()`.
  Checked against ESPHome 2026.11.3 sources; re-check on upgrade.
- lwIP socket surface on ESP-IDF (`lwip_socket/connect/select/sendto`,
  `lwip_fcntl` + `O_NONBLOCK`, `inet_aton`, `lwip_getaddrinfo`) and
  errno behavior for nonblocking connect (`EINPROGRESS`).
- `std::function` lambda gates: one-time allocation if the generated
  lambda captures; steady-state cost is one cached call per second.
- On-device behavior: probe timing under BLE proxy load, heap numbers,
  OTA/API suspension, capture-image absence.
