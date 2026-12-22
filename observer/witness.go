package main

// Lightweight ESP32 witness ingestion.
//
// ESP32 devices are not memberlist members. They send one compact,
// HMAC-SHA256-authenticated UDP packet (see esp32-witness/README.md for
// the wire format) to one or more LAN observers. A receiving observer
// verifies the packet, converts each target result into a normal signed
// observation envelope (payload voter = witness identity, relay = this
// observer), and gossips it. Every observer verifies the relay signature
// and the witness registry entry (class "witness", weight 0.5) before
// counting it, so a witness can never outweigh a server or observer.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

const (
	witnessMagic       = "QWIT"
	witnessVersion     = 1
	witnessHeaderLen   = 4 + 1 + 1 + 4 + 4 + 4 + 4 + 4 + 1 + 1 + 1
	witnessMACLen      = 16 // truncated HMAC-SHA256
	witnessMaxPacket   = 512
	witnessMaxTargets  = 8
	witnessFlagCapture = 0x01
	witnessFlagHeapOK  = 0x02
)

type witnessTarget struct {
	Name      string
	State     string
	LatencyMS int
}

type witnessPacket struct {
	DeviceID         string
	BootID           uint32
	Sequence         uint32
	UptimeMS         uint32
	HeapMinFree      uint32
	HeapLargestBlock uint32
	WiFiRSSI         int
	Flags            byte
	Targets          []witnessTarget
}

// parseWitnessPacket parses and authenticates one packet. The MAC is
// verified before any field beyond the header is trusted.
func parseWitnessPacket(raw []byte, keyFor func(deviceID string) ([]byte, bool)) (*witnessPacket, error) {
	if len(raw) < witnessHeaderLen+witnessMACLen || len(raw) > witnessMaxPacket {
		return nil, fmt.Errorf("packet length %d out of range", len(raw))
	}
	if string(raw[0:4]) != witnessMagic {
		return nil, fmt.Errorf("bad magic")
	}
	if raw[4] != witnessVersion {
		return nil, fmt.Errorf("unsupported version %d", raw[4])
	}
	deviceIDLen := int(raw[5])
	targetCount := int(raw[28])
	if deviceIDLen == 0 || deviceIDLen > 64 {
		return nil, fmt.Errorf("bad device id length %d", deviceIDLen)
	}
	if targetCount > witnessMaxTargets {
		return nil, fmt.Errorf("too many targets %d", targetCount)
	}
	bodyEnd := len(raw) - witnessMACLen
	if witnessHeaderLen+deviceIDLen > bodyEnd {
		return nil, fmt.Errorf("truncated device id")
	}
	deviceID := string(raw[witnessHeaderLen : witnessHeaderLen+deviceIDLen])
	key, ok := keyFor(deviceID)
	if !ok || len(key) < 16 {
		return nil, fmt.Errorf("unknown witness device")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(raw[:bodyEnd])
	if !hmac.Equal(mac.Sum(nil)[:witnessMACLen], raw[bodyEnd:]) {
		return nil, fmt.Errorf("bad mac")
	}
	pkt := &witnessPacket{
		DeviceID:         deviceID,
		BootID:           binary.LittleEndian.Uint32(raw[6:10]),
		Sequence:         binary.LittleEndian.Uint32(raw[10:14]),
		UptimeMS:         binary.LittleEndian.Uint32(raw[14:18]),
		HeapMinFree:      binary.LittleEndian.Uint32(raw[18:22]),
		HeapLargestBlock: binary.LittleEndian.Uint32(raw[22:26]),
		WiFiRSSI:         int(int8(raw[26])),
		Flags:            raw[27],
	}
	off := witnessHeaderLen + deviceIDLen
	for i := 0; i < targetCount; i++ {
		if off+4 > bodyEnd {
			return nil, fmt.Errorf("truncated target %d", i)
		}
		nameLen := int(raw[off])
		stateByte := raw[off+1]
		latency := int(binary.LittleEndian.Uint16(raw[off+2 : off+4]))
		off += 4
		if nameLen == 0 || nameLen > 64 || off+nameLen > bodyEnd {
			return nil, fmt.Errorf("bad target name length %d", nameLen)
		}
		name := string(raw[off : off+nameLen])
		off += nameLen
		state := "unknown"
		switch stateByte {
		case 1:
			state = "up"
		case 2:
			state = "down"
		case 0:
		default:
			return nil, fmt.Errorf("bad target state %d", stateByte)
		}
		pkt.Targets = append(pkt.Targets, witnessTarget{Name: name, State: state, LatencyMS: latency})
	}
	if off != bodyEnd {
		return nil, fmt.Errorf("trailing bytes")
	}
	return pkt, nil
}

func witnessSourceAllowed(dev WitnessDevice, sourceIP string) bool {
	if len(dev.AllowedSourceSubnets) == 0 {
		return true
	}
	ip := net.ParseIP(sourceIP)
	if ip == nil {
		return false
	}
	for _, subnet := range dev.AllowedSourceSubnets {
		_, network, err := net.ParseCIDR(subnet)
		if err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

// ingestWitnessPacket verifies one packet and gossips one envelope per
// target. Capture-mode packets and heap-guard failures abstain: they are
// authenticated but produce no decisive votes.
func (o *observer) ingestWitnessPacket(raw []byte, sourceIP string, now time.Time) int {
	cfg := o.cfg
	if cfg.ESP32Witness == nil {
		return 0
	}
	pkt, err := parseWitnessPacket(raw, func(deviceID string) ([]byte, bool) {
		dev, ok := cfg.ESP32Witness.Devices[deviceID]
		if !ok {
			return nil, false
		}
		key, err := decodeKeyMaterial(dev.HMACKey)
		return key, err == nil
	})
	if err != nil {
		o.store.reject()
		o.log.Printf("witness packet from %s rejected: %v", sourceIP, err)
		return 0
	}
	dev := cfg.ESP32Witness.Devices[pkt.DeviceID]
	if !witnessSourceAllowed(dev, sourceIP) {
		o.store.reject()
		o.log.Printf("witness %s from disallowed source %s", pkt.DeviceID, sourceIP)
		return 0
	}
	if len(dev.AllowedRelays) > 0 && !contains(dev.AllowedRelays, cfg.Voter) {
		o.store.reject()
		return 0
	}
	abstain := pkt.Flags&witnessFlagCapture != 0 || pkt.Flags&witnessFlagHeapOK == 0
	accepted := 0
	for _, t := range pkt.Targets {
		if _, ok := cfg.Targets[t.Name]; !ok {
			continue
		}
		state, detail := t.State, fmt.Sprintf("esp32 witness heap_min=%d largest=%d rssi=%d",
			pkt.HeapMinFree, pkt.HeapLargestBlock, pkt.WiFiRSSI)
		if abstain {
			state, detail = "unknown", "esp32 witness abstaining (capture mode or heap guard)"
		}
		env := signWitnessEnvelope(o.key, Payload{
			V: version, Voter: dev.Voter, Target: t.Name, State: state,
			Detail: detail, LatencyMS: t.LatencyMS,
			TS:    float64(now.Unix()),
			Nonce: fmt.Sprintf("w-%d-%d", pkt.BootID, pkt.Sequence),
		}, WitnessAttestation{
			Relay: cfg.Voter, DeviceID: pkt.DeviceID, BootID: pkt.BootID,
			Sequence: pkt.Sequence, HeapMinFree: pkt.HeapMinFree,
			HeapLargestBlock: pkt.HeapLargestBlock, WiFiRSSI: pkt.WiFiRSSI,
		})
		if o.store.accept(env, now, true) {
			accepted++
		}
	}
	return accepted
}

// startWitnessListener runs the UDP ingestion socket until shutdown.
// One socket, fixed buffer, no per-packet allocation beyond parsing.
func (o *observer) startWitnessListener() error {
	cfg := o.cfg
	if cfg.ESP32Witness == nil || cfg.ESP32Witness.Bind == "" {
		return nil
	}
	addr, err := net.ResolveUDPAddr("udp", cfg.ESP32Witness.Bind)
	if err != nil {
		return fmt.Errorf("esp32_witness.bind: %w", err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("esp32_witness.bind: %w", err)
	}
	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		defer conn.Close()
		go func() {
			<-o.done
			conn.Close()
		}()
		buf := make([]byte, witnessMaxPacket)
		for {
			n, remote, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			raw := make([]byte, n)
			copy(raw, buf[:n])
			o.ingestWitnessPacket(raw, remote.IP.String(), time.Now())
		}
	}()
	o.log.Printf("esp32 witness UDP listener on %s", cfg.ESP32Witness.Bind)
	return nil
}
