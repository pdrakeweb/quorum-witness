"""Tests for the QWIT v1 reference encoder/decoder (tools/qwit.py).

Run: python3 -m unittest discover -s tests -v   (from esp32-witness/)
The pinned vector below is the contract: the ESP32 component and any
receiver must reproduce/accept exactly these bytes for these inputs.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

from qwit import (  # noqa: E402
    MAX_PACKET,
    STATE_DOWN,
    STATE_UNKNOWN,
    STATE_UP,
    Packet,
    PacketError,
    TargetVote,
    decode_packet,
    encode_packet,
)

KEY = b"test-vector-key-0123456789abcdef"

VECTOR_PACKET = Packet(
    device_id="witness-01",
    boot_id=0x01020304,
    sequence=42,
    uptime_ms=123456,
    heap_min_free=45056,
    heap_largest_block=61440,
    wifi_rssi=-57,
    capture_mode=False,
    heap_guard_ok=True,
    targets=[
        TargetVote("gateway", STATE_UP, 3),
        TargetVote("server-a", STATE_DOWN, 0),
        TargetVote("server-b", STATE_UNKNOWN, 0),
    ],
)
VECTOR_HEX = (
    "51574954010a040302012a00000040e2010000b0000000f00000c70203"
    "7769746e6573732d3031"
    "0701030067617465776179"
    "080200007365727665722d61"
    "080000007365727665722d62"
    "3f7cbbbed1d9708dc8ad6fa79faf4d8e"
)


class TestVector(unittest.TestCase):
    def test_encode_matches_vector(self):
        self.assertEqual(encode_packet(VECTOR_PACKET, KEY).hex(), VECTOR_HEX)

    def test_decode_vector(self):
        packet = decode_packet(bytes.fromhex(VECTOR_HEX), KEY)
        self.assertEqual(packet, VECTOR_PACKET)
        self.assertFalse(packet.abstaining)
        self.assertEqual(
            set(packet.decisive_votes()), {"gateway", "server-a"}
        )


class TestRoundTrip(unittest.TestCase):
    def test_capture_abstain(self):
        packet = Packet(
            device_id="witness-02",
            boot_id=7,
            sequence=0,
            uptime_ms=1000,
            heap_min_free=20000,
            heap_largest_block=21000,
            wifi_rssi=-80,
            capture_mode=True,
            heap_guard_ok=True,
            targets=[TargetVote("gateway", STATE_UNKNOWN, 0)],
        )
        decoded = decode_packet(encode_packet(packet, KEY), KEY)
        self.assertEqual(decoded, packet)
        self.assertTrue(decoded.abstaining)
        self.assertEqual(decoded.decisive_votes(), {})

    def test_heap_guard_abstain(self):
        packet = Packet(
            device_id="witness-02",
            boot_id=7,
            sequence=1,
            uptime_ms=31000,
            heap_min_free=9000,
            heap_largest_block=8000,
            wifi_rssi=-61,
            capture_mode=False,
            heap_guard_ok=False,
            targets=[TargetVote("gateway", STATE_UP, 2)],
        )
        decoded = decode_packet(encode_packet(packet, KEY), KEY)
        # Even an "up" state is not decisive when the heap guard tripped.
        self.assertTrue(decoded.abstaining)
        self.assertEqual(decoded.decisive_votes(), {})

    def test_max_targets_fits(self):
        packet = Packet(
            device_id="d" * 32,
            boot_id=0xFFFFFFFF,
            sequence=0xFFFFFFFF,
            uptime_ms=0xFFFFFFFF,
            heap_min_free=0,
            heap_largest_block=0,
            wifi_rssi=-128,
            capture_mode=False,
            heap_guard_ok=True,
            targets=[TargetVote("t" * 32, STATE_UP, 65535)] * 8,
        )
        encoded = encode_packet(packet, KEY)
        self.assertLessEqual(len(encoded), MAX_PACKET)
        self.assertEqual(decode_packet(encoded, KEY), packet)


class TestRejects(unittest.TestCase):
    def setUp(self):
        self.encoded = encode_packet(VECTOR_PACKET, KEY)

    def test_tampered_payload(self):
        bad = bytearray(self.encoded)
        bad[40] ^= 0x01
        with self.assertRaises(PacketError):
            decode_packet(bytes(bad), KEY)

    def test_wrong_key(self):
        with self.assertRaises(PacketError):
            decode_packet(self.encoded, b"wrong-key-wrong-key-wrong-key-00")

    def test_truncated(self):
        with self.assertRaises(PacketError):
            decode_packet(self.encoded[:-1], KEY)

    def test_trailing_bytes(self):
        with self.assertRaises(PacketError):
            decode_packet(self.encoded + b"\x00", KEY)

    def test_bad_magic_and_version(self):
        for index, value in ((0, 0x00), (4, 0x02)):
            bad = bytearray(self.encoded)
            bad[index] = value
            # key=None: structural checks must fire even without HMAC.
            with self.assertRaises(PacketError):
                decode_packet(bytes(bad), None)

    def test_encode_rejects(self):
        base = dict(
            device_id="witness-01",
            boot_id=1,
            sequence=1,
            uptime_ms=1,
            heap_min_free=1,
            heap_largest_block=1,
            wifi_rssi=-50,
            capture_mode=False,
            heap_guard_ok=True,
        )
        with self.assertRaises(PacketError):  # 9 targets
            encode_packet(
                Packet(targets=[TargetVote("a", STATE_UP)] * 9, **base), KEY
            )
        with self.assertRaises(PacketError):  # name too long
            encode_packet(
                Packet(targets=[TargetVote("x" * 33, STATE_UP)], **base), KEY
            )
        with self.assertRaises(PacketError):  # bad state
            encode_packet(
                Packet(targets=[TargetVote("a", 3)], **base), KEY
            )
        with self.assertRaises(PacketError):  # latency overflow
            encode_packet(
                Packet(targets=[TargetVote("a", STATE_UP, 65536)], **base), KEY
            )


if __name__ == "__main__":
    unittest.main()
