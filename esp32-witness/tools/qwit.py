#!/usr/bin/env python3
"""Host-side reference encoder/decoder for the QWIT v1 witness protocol.

This is the executable specification the ESP32 component
(components/quorum_witness) and any receiver must agree with byte for
byte. Tests in ../tests pin a fixed test vector.

Packet v1 (little-endian):
  magic "QWIT" (4), version u8=1, device_id_len u8, boot_id u32,
  sequence u32, uptime_ms u32, heap_min_free u32, heap_largest_block u32,
  wifi_rssi i8, flags u8 (bit0 capture_mode, bit1 heap_guard_ok),
  target_count u8, device_id bytes, then per target:
  name_len u8, state u8 (0 unknown, 1 up, 2 down), latency_ms u16,
  name bytes; finally HMAC-SHA256 truncated to 16 bytes over all
  preceding bytes. Max packet 512 bytes, max 8 targets.

A vote is decisive only when capture_mode is false, heap_guard_ok is
true, and the target state is up/down. Anything else is an abstention.

CLI (key from --key or $QWIT_KEY; never commit a real key):
  qwit.py decode --hex <packet hex>
  qwit.py listen --port 8791          # bench receiver, prints packets
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import socket
import struct
import sys
from dataclasses import dataclass, field

MAGIC = b"QWIT"
VERSION = 1
HEADER = struct.Struct("<4sBBIIIIIbBB")  # 29 bytes
HEADER_LEN = HEADER.size
HMAC_LEN = 16
MAX_PACKET = 512
MAX_TARGETS = 8
MAX_DEVICE_ID_LEN = 32
MAX_TARGET_NAME_LEN = 32

STATE_UNKNOWN = 0
STATE_UP = 1
STATE_DOWN = 2
STATE_NAMES = {STATE_UNKNOWN: "unknown", STATE_UP: "up", STATE_DOWN: "down"}

FLAG_CAPTURE_MODE = 0x01
FLAG_HEAP_GUARD_OK = 0x02


@dataclass
class TargetVote:
    name: str
    state: int
    latency_ms: int = 0

    @property
    def decisive(self) -> bool:
        return self.state in (STATE_UP, STATE_DOWN)


@dataclass
class Packet:
    device_id: str
    boot_id: int
    sequence: int
    uptime_ms: int
    heap_min_free: int
    heap_largest_block: int
    wifi_rssi: int
    capture_mode: bool
    heap_guard_ok: bool
    targets: list[TargetVote] = field(default_factory=list)

    @property
    def abstaining(self) -> bool:
        """True when no target vote in this packet may be counted."""
        return self.capture_mode or not self.heap_guard_ok

    def decisive_votes(self) -> dict[str, TargetVote]:
        if self.abstaining:
            return {}
        return {t.name: t for t in self.targets if t.decisive}


class PacketError(ValueError):
    pass


def _check_id(value: str, max_len: int, label: str) -> bytes:
    raw = value.encode("ascii")  # raises UnicodeEncodeError if not ASCII
    if not (1 <= len(raw) <= max_len):
        raise PacketError(f"{label} must be 1-{max_len} ASCII chars: {value!r}")
    return raw


def encode_packet(packet: Packet, key: bytes) -> bytes:
    device_id = _check_id(packet.device_id, MAX_DEVICE_ID_LEN, "device_id")
    if len(packet.targets) > MAX_TARGETS:
        raise PacketError(f"at most {MAX_TARGETS} targets")
    flags = (FLAG_CAPTURE_MODE if packet.capture_mode else 0) | (
        FLAG_HEAP_GUARD_OK if packet.heap_guard_ok else 0
    )
    body = bytearray(
        HEADER.pack(
            MAGIC,
            VERSION,
            len(device_id),
            packet.boot_id & 0xFFFFFFFF,
            packet.sequence & 0xFFFFFFFF,
            packet.uptime_ms & 0xFFFFFFFF,
            packet.heap_min_free & 0xFFFFFFFF,
            packet.heap_largest_block & 0xFFFFFFFF,
            packet.wifi_rssi,
            flags,
            len(packet.targets),
        )
    )
    body += device_id
    for target in packet.targets:
        name = _check_id(target.name, MAX_TARGET_NAME_LEN, "target name")
        if target.state not in STATE_NAMES:
            raise PacketError(f"bad target state {target.state}")
        if not (0 <= target.latency_ms <= 0xFFFF):
            raise PacketError(f"latency_ms out of range: {target.latency_ms}")
        body += struct.pack("<BBH", len(name), target.state, target.latency_ms)
        body += name
    if len(body) + HMAC_LEN > MAX_PACKET:
        raise PacketError(f"packet would exceed {MAX_PACKET} bytes")
    mac = hmac.new(key, bytes(body), hashlib.sha256).digest()[:HMAC_LEN]
    return bytes(body) + mac


def decode_packet(data: bytes, key: bytes | None = None) -> Packet:
    """Parse and (when key is given) authenticate one packet.

    Raises PacketError on any structural problem or HMAC mismatch.
    Receivers must always pass the key; key=None is for offline
    inspection of captures only.
    """
    if len(data) < HEADER_LEN + 1 + HMAC_LEN:
        raise PacketError(f"packet too short: {len(data)} bytes")
    if len(data) > MAX_PACKET:
        raise PacketError(f"packet too long: {len(data)} bytes")
    if key is not None:
        expected = hmac.new(key, data[:-HMAC_LEN], hashlib.sha256).digest()[
            :HMAC_LEN
        ]
        if not hmac.compare_digest(expected, data[-HMAC_LEN:]):
            raise PacketError("HMAC mismatch")
    (
        magic,
        version,
        device_id_len,
        boot_id,
        sequence,
        uptime_ms,
        heap_min_free,
        heap_largest_block,
        wifi_rssi,
        flags,
        target_count,
    ) = HEADER.unpack_from(data)
    if magic != MAGIC:
        raise PacketError(f"bad magic {magic!r}")
    if version != VERSION:
        raise PacketError(f"unsupported version {version}")
    if not (1 <= device_id_len <= MAX_DEVICE_ID_LEN):
        raise PacketError(f"bad device_id_len {device_id_len}")
    if target_count > MAX_TARGETS:
        raise PacketError(f"bad target_count {target_count}")
    if flags & ~(FLAG_CAPTURE_MODE | FLAG_HEAP_GUARD_OK):
        raise PacketError(f"unknown flag bits set: {flags:#04x}")

    offset = HEADER_LEN
    end = len(data) - HMAC_LEN
    if offset + device_id_len > end:
        raise PacketError("truncated device_id")
    try:
        device_id = data[offset : offset + device_id_len].decode("ascii")
    except UnicodeDecodeError as exc:
        raise PacketError("device_id is not ASCII") from exc
    offset += device_id_len

    targets: list[TargetVote] = []
    for _ in range(target_count):
        if offset + 4 > end:
            raise PacketError("truncated target header")
        name_len, state, latency_ms = struct.unpack_from("<BBH", data, offset)
        offset += 4
        if not (1 <= name_len <= MAX_TARGET_NAME_LEN):
            raise PacketError(f"bad target name_len {name_len}")
        if state not in STATE_NAMES:
            raise PacketError(f"bad target state {state}")
        if offset + name_len > end:
            raise PacketError("truncated target name")
        try:
            name = data[offset : offset + name_len].decode("ascii")
        except UnicodeDecodeError as exc:
            raise PacketError("target name is not ASCII") from exc
        offset += name_len
        targets.append(TargetVote(name=name, state=state, latency_ms=latency_ms))
    if offset != end:
        raise PacketError(f"{end - offset} trailing bytes before HMAC")

    return Packet(
        device_id=device_id,
        boot_id=boot_id,
        sequence=sequence,
        uptime_ms=uptime_ms,
        heap_min_free=heap_min_free,
        heap_largest_block=heap_largest_block,
        wifi_rssi=wifi_rssi,
        capture_mode=bool(flags & FLAG_CAPTURE_MODE),
        heap_guard_ok=bool(flags & FLAG_HEAP_GUARD_OK),
        targets=targets,
    )


def _format(packet: Packet) -> str:
    votes = " ".join(
        f"{t.name}={STATE_NAMES[t.state]}({t.latency_ms}ms)"
        for t in packet.targets
    )
    return (
        f"{packet.device_id} boot={packet.boot_id:#010x} seq={packet.sequence} "
        f"uptime={packet.uptime_ms}ms heap_min={packet.heap_min_free} "
        f"largest={packet.heap_largest_block} rssi={packet.wifi_rssi} "
        f"capture={packet.capture_mode} heap_ok={packet.heap_guard_ok} "
        f"abstaining={packet.abstaining} [{votes}]"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--key", default=os.environ.get("QWIT_KEY"),
                        help="HMAC key (or set QWIT_KEY)")
    sub = parser.add_subparsers(dest="command", required=True)
    decode = sub.add_parser("decode", help="decode one packet from hex")
    decode.add_argument("--hex", required=True)
    listen = sub.add_parser("listen", help="UDP bench receiver")
    listen.add_argument("--port", type=int, default=8791)
    listen.add_argument("--bind", default="0.0.0.0")
    args = parser.parse_args(argv)

    if not args.key:
        parser.error("pass --key or set QWIT_KEY")
    key = args.key.encode()

    if args.command == "decode":
        try:
            packet = decode_packet(bytes.fromhex(args.hex), key)
        except (PacketError, ValueError) as exc:
            print(f"invalid packet: {exc}", file=sys.stderr)
            return 1
        print(_format(packet))
        return 0

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.bind, args.port))
    print(f"listening on {args.bind}:{args.port}/udp (Ctrl-C to stop)")
    try:
        while True:
            data, addr = sock.recvfrom(MAX_PACKET + 1)
            try:
                packet = decode_packet(data, key)
            except PacketError as exc:
                print(f"{addr[0]}:{addr[1]} invalid ({len(data)}B): {exc}")
                continue
            print(f"{addr[0]}:{addr[1]} {_format(packet)}")
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
