package main

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"log"
	"os"
	"testing"
	"time"
)

func encodeWitnessPacket(key []byte, deviceID string, boot, seq uint32, flags byte,
	targets []witnessTarget) []byte {
	raw := make([]byte, 0, 256)
	raw = append(raw, witnessMagic...)
	raw = append(raw, witnessVersion, byte(len(deviceID)))
	var u32 [4]byte
	for _, v := range []uint32{boot, seq, 60000, 39000, 36000} {
		binary.LittleEndian.PutUint32(u32[:], v)
		raw = append(raw, u32[:]...)
	}
	raw = append(raw, byte(201), flags, byte(len(targets)))
	raw = append(raw, deviceID...)
	for _, t := range targets {
		state := byte(0)
		if t.State == "up" {
			state = 1
		} else if t.State == "down" {
			state = 2
		}
		raw = append(raw, byte(len(t.Name)), state, byte(t.LatencyMS), byte(t.LatencyMS>>8))
		raw = append(raw, t.Name...)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(raw)
	return append(raw, mac.Sum(nil)[:witnessMACLen]...)
}

func witnessTestObserver(t *testing.T) (*observer, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	cfg := &Config{
		Voter:      "srv-a",
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Seed()),
		Registry: map[string]RegistryEntry{
			"srv-a":     {Domain: "lan", Class: "server", PublicKey: base64.StdEncoding.EncodeToString(pub)},
			"esp32-one": {Domain: "lan", Class: "witness"},
		},
		Targets: map[string]Target{"svc": {Probes: []Probe{{Type: "tcp", Host: "192.168.1.10", Port: 443}}}},
		ESP32Witness: &ESP32WitnessConfig{Devices: map[string]WitnessDevice{
			"esp32-one": {Voter: "esp32-one", HMACKey: hex.EncodeToString(key),
				AllowedSourceSubnets: []string{"192.168.1.0/24"}},
		}},
	}
	o, err := newObserver(cfg)
	if err != nil {
		t.Fatal(err)
	}
	o.log = log.New(os.Stderr, "test ", 0)
	return o, key
}

func TestWitnessPacketIngestAndWeight(t *testing.T) {
	o, key := witnessTestObserver(t)
	now := time.Now()
	raw := encodeWitnessPacket(key, "esp32-one", 7, 1, witnessFlagHeapOK,
		[]witnessTarget{{Name: "svc", State: "up", LatencyMS: 3}})
	if got := o.ingestWitnessPacket(raw, "192.168.1.50", now); got != 1 {
		t.Fatalf("accepted %d, want 1", got)
	}
	votes := o.store.votes("svc")
	if len(votes) != 1 || votes[0].Voter != "esp32-one" || votes[0].Weight != 0.5 ||
		votes[0].Class != "witness" || votes[0].State != "up" {
		t.Fatalf("votes %+v", votes)
	}
	// Exact duplicate is idempotent, older sequence is rejected.
	if got := o.ingestWitnessPacket(raw, "192.168.1.50", now); got != 0 {
		t.Fatalf("duplicate accepted %d", got)
	}
	older := encodeWitnessPacket(key, "esp32-one", 7, 0, witnessFlagHeapOK,
		[]witnessTarget{{Name: "svc", State: "down"}})
	if got := o.ingestWitnessPacket(older, "192.168.1.50", now.Add(time.Second)); got != 0 {
		t.Fatalf("older sequence accepted %d", got)
	}
	if votes := o.store.votes("svc"); votes[0].State != "up" {
		t.Fatalf("replay changed vote %+v", votes)
	}
}

func TestWitnessPacketRejectsBadMACSourceAndCaptureAbstains(t *testing.T) {
	o, key := witnessTestObserver(t)
	now := time.Now()
	raw := encodeWitnessPacket(key, "esp32-one", 1, 1, witnessFlagHeapOK,
		[]witnessTarget{{Name: "svc", State: "down"}})
	bad := append([]byte(nil), raw...)
	bad[len(bad)-1] ^= 0xff
	if got := o.ingestWitnessPacket(bad, "192.168.1.50", now); got != 0 {
		t.Fatalf("bad MAC accepted %d", got)
	}
	if got := o.ingestWitnessPacket(raw, "10.0.0.9", now); got != 0 {
		t.Fatalf("disallowed source accepted %d", got)
	}
	capture := encodeWitnessPacket(key, "esp32-one", 1, 2,
		witnessFlagCapture|witnessFlagHeapOK,
		[]witnessTarget{{Name: "svc", State: "down"}})
	if got := o.ingestWitnessPacket(capture, "192.168.1.50", now); got != 1 {
		t.Fatalf("capture abstention accepted %d, want 1 unknown", got)
	}
	if votes := o.store.votes("svc"); len(votes) != 1 || votes[0].State != "unknown" {
		t.Fatalf("capture vote %+v", votes)
	}
}

func TestWitnessCannotOutweighServer(t *testing.T) {
	now := time.Now()
	rules := defaultRules()
	votes := []Vote{
		{Voter: "oci", Domain: "oci", Class: "observer", Weight: 3, State: "down", TS: float64(now.Unix())},
		{Voter: "srv", Domain: "lan", Class: "server", Weight: 2, State: "up", TS: float64(now.Unix())},
		{Voter: "esp", Domain: "lan", Class: "witness", Weight: 0.5, State: "up", TS: float64(now.Unix())},
	}
	rules.VetoDomains = []string{"lan"}
	d := evaluate(votes, rules, now.Add(-2*time.Minute), time.Time{}, "")
	// LAN up votes veto an OCI-only down majority; witness weight is
	// recorded fractionally and never counts as a LAN server down vote.
	if d.UpWeight != 2.5 || d.DownWeight != 3 || d.Majority != "" {
		t.Fatalf("decision %+v", d)
	}
}
