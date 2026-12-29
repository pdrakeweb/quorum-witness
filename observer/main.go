// Command observer is a gossip-based quorum witness.
//
// Every observer probes the same targets, signs its observations with its
// own Ed25519 key, and disseminates them with HashiCorp memberlist (SWIM
// gossip). There is no central aggregator: each observer independently
// merges the signed observations it has received and computes the same
// weighted verdict. No majority => hold; the current primary stays primary.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hashicorp/memberlist"
)

const version = 2

var classWeights = map[string]float64{"observer": 3, "server": 2, "client": 1, "witness": 0.5, "operator": 0}

// ------------------------------------------------------------------ config

type RegistryEntry struct {
	Domain         string  `json:"domain"`
	Class          string  `json:"class"`
	Weight         float64 `json:"weight,omitempty"`
	PublicKey      string  `json:"public_key"` // base64 Ed25519 public key
	DashboardURL   string  `json:"dashboard_url,omitempty"`
	DashboardLabel string  `json:"dashboard_label,omitempty"`
}

func (e RegistryEntry) effectiveWeight() float64 {
	if e.Weight > 0 {
		return e.Weight
	}
	if w, ok := classWeights[e.Class]; ok {
		return w
	}
	return 1
}

type Probe struct {
	Type           string `json:"type"`
	Host           string `json:"host,omitempty"`
	Port           int    `json:"port,omitempty"`
	URL            string `json:"url,omitempty"`
	ExpectStatus   []int  `json:"expect_status,omitempty"`
	Insecure       bool   `json:"insecure,omitempty"`
	QName          string `json:"qname,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

type TargetRules struct {
	VetoDomains []string `json:"veto_domains,omitempty"`
}

type Target struct {
	Probes []Probe     `json:"probes"`
	Rules  TargetRules `json:"rules,omitempty"`
}

type Rules struct {
	MinFreshVoters   int      `json:"min_fresh_voters"`
	MinDomains       int      `json:"min_domains"`
	MajorityFraction float64  `json:"majority_fraction"`
	VoteTTLSeconds   int      `json:"vote_ttl_seconds"`
	SustainedSeconds int      `json:"sustained_seconds"`
	VetoDomains      []string `json:"veto_domains,omitempty"`
}

func defaultRules() Rules {
	return Rules{MinFreshVoters: 3, MinDomains: 2, MajorityFraction: 0.5,
		VoteTTLSeconds: 90, SustainedSeconds: 90}
}

type WitnessDevice struct {
	Voter                string   `json:"voter"`
	HMACKey              string   `json:"hmac_key"` // hex or base64, secret
	AllowedSourceSubnets []string `json:"allowed_source_subnets,omitempty"`
	AllowedRelays        []string `json:"allowed_relays,omitempty"`
}

type ESP32WitnessConfig struct {
	Bind    string                   `json:"bind,omitempty"` // host:port UDP
	Devices map[string]WitnessDevice `json:"devices,omitempty"`
}

type Config struct {
	Voter           string                   `json:"voter"`
	Class           string                   `json:"class,omitempty"`
	PrivateKey      string                   `json:"private_key"` // base64 Ed25519 seed or private key
	ClusterKey      string                   `json:"cluster_key"` // hex or base64, 32 bytes
	Registry        map[string]RegistryEntry `json:"registry"`
	Targets         map[string]Target        `json:"targets"`
	Rules           *Rules                   `json:"rules,omitempty"`
	Peers           []string                 `json:"peers,omitempty"` // host:port gossip seeds
	BindAddr        string                   `json:"bind_addr,omitempty"`
	AdvertiseAddr   string                   `json:"advertise_addr,omitempty"` // IP or "auto-lan"
	GossipPort      int                      `json:"gossip_port,omitempty"`
	DashboardBinds  []string                 `json:"dashboard_binds,omitempty"` // host:port list
	DashboardURL    string                   `json:"dashboard_url,omitempty"`   // advertised to peers for dashboard links
	DashboardLabel  string                   `json:"dashboard_label,omitempty"` // link label; defaults to voter name
	IntervalSeconds int                      `json:"interval_seconds,omitempty"`
	LanOnly         bool                     `json:"lan_only,omitempty"`
	HomeSubnets     []string                 `json:"home_subnets,omitempty"`
	LanGateway      string                   `json:"lan_gateway,omitempty"`
	ESP32Witness    *ESP32WitnessConfig      `json:"esp32_witness,omitempty"`
	Maintenance     *MaintenanceConfig       `json:"maintenance,omitempty"`
	History         *HistoryConfig           `json:"history,omitempty"`
}

func (c *Config) rules() Rules {
	r := defaultRules()
	if c.Rules != nil {
		// Zero fields fall back to defaults field-by-field.
		if c.Rules.MinFreshVoters > 0 {
			r.MinFreshVoters = c.Rules.MinFreshVoters
		}
		if c.Rules.MinDomains > 0 {
			r.MinDomains = c.Rules.MinDomains
		}
		if c.Rules.MajorityFraction > 0 {
			r.MajorityFraction = c.Rules.MajorityFraction
		}
		if c.Rules.VoteTTLSeconds > 0 {
			r.VoteTTLSeconds = c.Rules.VoteTTLSeconds
		}
		if c.Rules.SustainedSeconds > 0 {
			r.SustainedSeconds = c.Rules.SustainedSeconds
		}
		r.VetoDomains = c.Rules.VetoDomains
	}
	return r
}

func loadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	if c.GossipPort == 0 {
		c.GossipPort = 7946
	}
	if c.IntervalSeconds == 0 {
		c.IntervalSeconds = 30
	}
	if len(c.HomeSubnets) == 0 {
		c.HomeSubnets = []string{"192.168.1.0/24"}
	}
	if c.LanGateway == "" {
		c.LanGateway = "192.168.1.1"
	}
	return &c, nil
}

func decodeKeyMaterial(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := hex.DecodeString(s); err == nil && len(b) > 0 {
		return b, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

func (c *Config) privateKey() (ed25519.PrivateKey, error) {
	raw, err := decodeKeyMaterial(c.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("private_key: %w", err)
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	default:
		return nil, fmt.Errorf("private_key: want %d-byte seed or %d-byte key, got %d",
			ed25519.SeedSize, ed25519.PrivateKeySize, len(raw))
	}
}

// ------------------------------------------------------------- observations

// Payload is signed as-is; field order in JSON is deterministic for a struct.
type Payload struct {
	V         int     `json:"v"`
	Voter     string  `json:"voter"`
	Target    string  `json:"target"`
	State     string  `json:"state"` // up | down | unknown
	Detail    string  `json:"detail"`
	LatencyMS int     `json:"latency_ms"`
	TS        float64 `json:"ts"` // unix seconds
	Nonce     string  `json:"nonce"`
}

// WitnessAttestation is present when a memberlist observer relays a
// lightweight ESP32 witness packet. The relay signs the envelope; the
// payload voter remains the witness identity from the local registry.
type WitnessAttestation struct {
	Relay            string `json:"relay"`
	DeviceID         string `json:"device_id"`
	BootID           uint32 `json:"boot_id"`
	Sequence         uint32 `json:"sequence"`
	HeapMinFree      uint32 `json:"heap_min_free,omitempty"`
	HeapLargestBlock uint32 `json:"heap_largest_block,omitempty"`
	WiFiRSSI         int    `json:"wifi_rssi,omitempty"`
}

type Envelope struct {
	Payload   Payload             `json:"payload"`
	Witness   *WitnessAttestation `json:"witness,omitempty"`
	Signature string              `json:"signature"` // base64 Ed25519
}

func envelopeSigningBytes(env Envelope) []byte {
	if env.Witness == nil {
		raw, _ := json.Marshal(env.Payload)
		return raw
	}
	raw, _ := json.Marshal(struct {
		Payload Payload             `json:"payload"`
		Witness *WitnessAttestation `json:"witness"`
	}{env.Payload, env.Witness})
	return raw
}

func signEnvelope(key ed25519.PrivateKey, p Payload) Envelope {
	env := Envelope{Payload: p}
	env.Signature = base64.StdEncoding.EncodeToString(
		ed25519.Sign(key, envelopeSigningBytes(env)))
	return env
}

func signWitnessEnvelope(key ed25519.PrivateKey, p Payload, att WitnessAttestation) Envelope {
	env := Envelope{Payload: p, Witness: &att}
	env.Signature = base64.StdEncoding.EncodeToString(
		ed25519.Sign(key, envelopeSigningBytes(env)))
	return env
}

// Vote is a verified observation enriched from the local registry. Domain,
// class and weight always come from the registry, never from the wire.
type Vote struct {
	Voter  string  `json:"voter"`
	Domain string  `json:"domain"`
	Class  string  `json:"class"`
	Weight float64 `json:"weight"`
	State  string  `json:"state"`
	TS     float64 `json:"ts"`
	Detail string  `json:"detail,omitempty"`
}

// ------------------------------------------------------------------- store

type store struct {
	mu            sync.Mutex
	cfg           *Config
	rules         Rules
	obs           map[string]map[string]Envelope // target -> voter -> envelope
	nonces        map[string]string              // voter:nonce -> payload hash
	witnessSeq    map[string]uint32              // device/boot -> highest sequence
	majoritySince map[string]time.Time
	majorityState map[string]string
	epoch         int64
	// maintenance state (maintenance.go)
	proposals           map[string]SignedProposal
	readiness           map[string]map[string]SignedReadinessVote
	memberBack          map[string]SignedMemberBack
	executions          map[string]SignedExecution
	maintRecords        map[string]*maintRecord
	maintNonces         map[string]string
	maintEpoch          int64
	maintCompletedEpoch int64
	broadcasts          *memberlist.TransmitLimitedQueue
	membersFn           func() int
	accepted            int64
	rejected            int64
	history             *historyRing
	lastVerdict         map[string]string
	lastMaintStatus     map[string]string
}

func newStore(cfg *Config) *store {
	s := &store{cfg: cfg, rules: cfg.rules(),
		obs:           map[string]map[string]Envelope{},
		nonces:        map[string]string{},
		witnessSeq:    map[string]uint32{},
		majoritySince: map[string]time.Time{},
		majorityState: map[string]string{}}
	s.initMaintenance()
	s.history = newHistoryRing(cfg)
	s.lastVerdict = map[string]string{}
	s.lastMaintStatus = map[string]string{}
	s.broadcasts = &memberlist.TransmitLimitedQueue{
		NumNodes: func() int {
			if s.membersFn != nil {
				return s.membersFn()
			}
			return 1
		},
		RetransmitMult: 3,
	}
	return s
}

type broadcastMsg struct {
	msg []byte
	key string // target/voter; newer invalidates older queued copy
}

func (b *broadcastMsg) Invalidates(other memberlist.Broadcast) bool {
	o, ok := other.(*broadcastMsg)
	return ok && o.key == b.key
}
func (b *broadcastMsg) Message() []byte { return b.msg }
func (b *broadcastMsg) Finished()       {}

// accept verifies and merges one envelope. Returns true if it became the
// latest observation for its voter/target. Idempotent for exact duplicates
// (broadcast + push/pull deliver the same envelope more than once).
func (s *store) accept(env Envelope, now time.Time, rebroadcast bool) bool {
	p := env.Payload
	entry, ok := s.cfg.Registry[p.Voter]
	if !ok {
		s.reject()
		return false
	}
	if _, ok := s.cfg.Targets[p.Target]; !ok {
		s.reject()
		return false
	}
	if p.State != "up" && p.State != "down" && p.State != "unknown" {
		s.reject()
		return false
	}
	signer := p.Voter
	if env.Witness != nil {
		if entry.Class != "witness" || s.cfg.ESP32Witness == nil {
			s.reject()
			return false
		}
		dev, ok := s.cfg.ESP32Witness.Devices[env.Witness.DeviceID]
		if !ok || dev.Voter != p.Voter || env.Witness.Relay == "" ||
			(len(dev.AllowedRelays) > 0 && !contains(dev.AllowedRelays, env.Witness.Relay)) {
			s.reject()
			return false
		}
		relayEntry, ok := s.cfg.Registry[env.Witness.Relay]
		if !ok || (relayEntry.Class != "server" && relayEntry.Class != "observer") {
			s.reject()
			return false
		}
		signer = env.Witness.Relay
	}
	signerEntry := s.cfg.Registry[signer]
	pubRaw, err := decodeKeyMaterial(signerEntry.PublicKey)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		s.reject()
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil {
		s.reject()
		return false
	}
	raw := envelopeSigningBytes(env)
	if !ed25519.Verify(ed25519.PublicKey(pubRaw), raw, sig) {
		s.reject()
		return false
	}
	ttl := float64(s.rules.VoteTTLSeconds)
	if p.TS > float64(now.Unix())+ttl || float64(now.Unix())-p.TS > ttl {
		s.reject() // stale or future-dated; never counts as fresh anyway
		return false
	}
	hash := fmt.Sprintf("%x", raw)
	s.mu.Lock()
	nonceKey := p.Voter + ":" + p.Nonce
	if prev, seen := s.nonces[nonceKey]; seen && prev != hash {
		s.mu.Unlock()
		s.reject() // nonce reuse with different payload: replay/forgery
		return false
	}
	if env.Witness != nil {
		seqKey := fmt.Sprintf("%s/%d", env.Witness.DeviceID, env.Witness.BootID)
		if prev, seen := s.witnessSeq[seqKey]; seen && env.Witness.Sequence < prev {
			s.mu.Unlock()
			s.reject() // replayed older witness packet
			return false
		}
		if env.Witness.Sequence > s.witnessSeq[seqKey] {
			s.witnessSeq[seqKey] = env.Witness.Sequence
		}
	}
	s.nonces[nonceKey] = hash
	byVoter := s.obs[p.Target]
	if byVoter == nil {
		byVoter = map[string]Envelope{}
		s.obs[p.Target] = byVoter
	}
	prevState := ""
	if cur, exists := byVoter[p.Voter]; exists {
		if cur.Payload.TS >= p.TS {
			s.mu.Unlock()
			return false // duplicate or older observation
		}
		prevState = cur.Payload.State
	}
	byVoter[p.Voter] = env
	s.accepted++
	// Prune nonce cache opportunistically.
	if len(s.nonces) > 4096 {
		s.nonces = map[string]string{nonceKey: hash}
	}
	s.mu.Unlock()
	s.recordObservation(env, prevState)
	if rebroadcast {
		msg, _ := json.Marshal(env)
		s.broadcasts.QueueBroadcast(&broadcastMsg{msg: msg, key: p.Target + "/" + p.Voter})
	}
	return true
}

func (s *store) reject() {
	s.mu.Lock()
	s.rejected++
	s.mu.Unlock()
}

func (s *store) votes(target string) []Vote {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Vote
	for voter, env := range s.obs[target] {
		entry := s.cfg.Registry[voter]
		out = append(out, Vote{Voter: voter, Domain: entry.Domain,
			Class: entry.Class, Weight: entry.effectiveWeight(),
			State: env.Payload.State, TS: env.Payload.TS,
			Detail: env.Payload.Detail})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Voter < out[j].Voter })
	return out
}

func (s *store) allEnvelopes() []Envelope {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Envelope
	for _, byVoter := range s.obs {
		for _, env := range byVoter {
			out = append(out, env)
		}
	}
	return out
}

// -------------------------------------------------------------- evaluation

type VoterView struct {
	Voter      string  `json:"voter"`
	Domain     string  `json:"domain"`
	Class      string  `json:"class"`
	Weight     float64 `json:"weight"`
	State      string  `json:"state"`
	AgeSeconds int     `json:"age_seconds"`
}

type Decision struct {
	Target           string      `json:"target"`
	Verdict          string      `json:"verdict"`
	Majority         string      `json:"majority,omitempty"`
	Sustained        bool        `json:"sustained"`
	FailoverEligible bool        `json:"failover_eligible"`
	Maintenance      bool        `json:"maintenance,omitempty"`
	MaintenanceID    string      `json:"maintenance_id,omitempty"`
	FailbackEligible bool        `json:"failback_eligible"`
	FreshVoters      int         `json:"fresh_voters"`
	DecisiveVoters   int         `json:"decisive_voters"`
	UpVotes          int         `json:"up_votes"`
	DownVotes        int         `json:"down_votes"`
	UpWeight         float64     `json:"up_weight"`
	DownWeight       float64     `json:"down_weight"`
	TotalWeight      float64     `json:"total_weight"`
	Domains          []string    `json:"domains"`
	Voters           []VoterView `json:"voters"`
	Reasons          []string    `json:"reasons"`
	Epoch            int64       `json:"epoch"`
	EvaluatedAt      float64     `json:"evaluated_at"`
}

// evaluate is the pure weighted-quorum policy, identical on every observer.
func evaluate(votes []Vote, rules Rules, now time.Time,
	majoritySince time.Time, majorityState string) Decision {
	ttl := float64(rules.VoteTTLSeconds)
	var fresh, decisive, up, down []Vote
	for _, v := range votes {
		if float64(now.Unix())-v.TS <= ttl {
			fresh = append(fresh, v)
			if v.State == "up" || v.State == "down" {
				decisive = append(decisive, v)
				if v.State == "up" {
					up = append(up, v)
				} else {
					down = append(down, v)
				}
			}
		}
	}
	domainSet := map[string]bool{}
	upW, downW := 0.0, 0.0
	for _, v := range decisive {
		domainSet[v.Domain] = true
	}
	for _, v := range up {
		upW += v.Weight
	}
	for _, v := range down {
		downW += v.Weight
	}
	domains := make([]string, 0, len(domainSet))
	for d := range domainSet {
		domains = append(domains, d)
	}
	sort.Strings(domains)

	d := Decision{Verdict: "hold_no_quorum", FreshVoters: len(fresh),
		DecisiveVoters: len(decisive), UpVotes: len(up), DownVotes: len(down),
		UpWeight: upW, DownWeight: downW, TotalWeight: upW + downW,
		Domains: domains, Reasons: []string{}}
	for _, v := range fresh {
		d.Voters = append(d.Voters, VoterView{Voter: v.Voter, Domain: v.Domain,
			Class: v.Class, Weight: v.Weight, State: v.State,
			AgeSeconds: int(float64(now.Unix()) - v.TS)})
	}
	if d.Voters == nil {
		d.Voters = []VoterView{}
	}

	majority := ""
	switch {
	case len(decisive) < rules.MinFreshVoters:
		d.Reasons = append(d.Reasons, fmt.Sprintf(
			"only %d fresh decisive voters (need %d); abstentions do not count",
			len(decisive), rules.MinFreshVoters))
	case len(domains) < rules.MinDomains:
		d.Reasons = append(d.Reasons, fmt.Sprintf(
			"only %d failure domain(s) %v (need %d)", len(domains), domains, rules.MinDomains))
	default:
		total := upW + downW
		switch {
		case total > 0 && downW/total > rules.MajorityFraction:
			// LAN veto: a remote observer alone seeing the LAN dark may be a
			// subnet-router/WAN failure. If a LAN server/observer also votes
			// down, the LAN is not unanimous and weights decide.
			veto := []string{}
			lanServerDown := false
			for _, v := range up {
				if contains(rules.VetoDomains, v.Domain) {
					veto = append(veto, v.Voter)
				}
			}
			for _, v := range down {
				if contains(rules.VetoDomains, v.Domain) && v.Class != "client" && v.Class != "witness" {
					lanServerDown = true
				}
			}
			if len(veto) > 0 && !lanServerDown {
				sort.Strings(veto)
				d.Reasons = append(d.Reasons, fmt.Sprintf(
					"down majority vetoed by UP vote(s) from %v in veto domain", veto))
			} else {
				majority = "down"
			}
		case total > 0 && upW/total > rules.MajorityFraction:
			majority = "up"
		default:
			d.Reasons = append(d.Reasons, fmt.Sprintf(
				"no weighted majority: %g down / %g up of %g weight; current primary stays primary",
				downW, upW, total))
		}
	}

	if majority != "" {
		d.Majority = majority
		if majorityState == majority && !majoritySince.IsZero() {
			held := now.Sub(majoritySince)
			d.Sustained = held >= time.Duration(rules.SustainedSeconds)*time.Second
			if !d.Sustained {
				d.Reasons = append(d.Reasons, fmt.Sprintf(
					"%s majority held %ds (need %ds sustained)",
					majority, int(held.Seconds()), rules.SustainedSeconds))
			}
		} else {
			d.Reasons = append(d.Reasons, majority+" majority just formed; sustained timer started")
		}
		if d.Sustained {
			d.Verdict = "majority_" + majority + "_sustained"
		} else {
			d.Verdict = "majority_" + majority + "_forming"
		}
	}
	d.FailoverEligible = majority == "down" && d.Sustained
	d.FailbackEligible = majority == "up" && d.Sustained
	return d
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func (s *store) decision(target string, now time.Time) Decision {
	rules := s.rules
	if t, ok := s.cfg.Targets[target]; ok && len(t.Rules.VetoDomains) > 0 {
		rules.VetoDomains = t.Rules.VetoDomains
	}
	votes := s.votes(target)
	s.mu.Lock()
	since, state := s.majoritySince[target], s.majorityState[target]
	s.mu.Unlock()
	d := evaluate(votes, rules, now, since, state)
	s.mu.Lock()
	if d.Majority != s.majorityState[target] {
		s.majorityState[target] = d.Majority
		if d.Majority != "" {
			s.majoritySince[target] = now
		} else {
			delete(s.majoritySince, target)
		}
		s.epoch++
		since, state = s.majoritySince[target], s.majorityState[target]
		s.mu.Unlock()
		d = evaluate(votes, rules, now, since, state)
		s.mu.Lock()
	}
	d.Target = target
	d.Epoch = s.epoch
	d.EvaluatedAt = float64(now.Unix())
	s.mu.Unlock()
	s.mu.Lock()
	prevVerdict := s.lastVerdict[target]
	if prevVerdict != d.Verdict {
		s.lastVerdict[target] = d.Verdict
	}
	s.mu.Unlock()
	if prevVerdict != "" && prevVerdict != d.Verdict && s.history != nil {
		raw, _ := json.Marshal(d)
		s.history.record(HistoryEvent{TS: now.Unix(), Type: "verdict",
			Target: target, State: d.Verdict,
			Detail: prevVerdict + " -> " + d.Verdict, Data: raw})
	}
	if id, suppressed := s.maintenanceSuppresses(target, now); suppressed {
		d.Maintenance = true
		d.MaintenanceID = id
		d.Verdict = "maintenance_hold"
		d.FailoverEligible = false
		d.FailbackEligible = false
		d.Reasons = append(d.Reasons,
			"approved maintenance "+id+" in progress; failure verdict suppressed")
	}
	return d
}

// ------------------------------------------------------------------ probes

func probeTCP(host string, port int, timeout time.Duration) (string, string) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprint(port)), timeout)
	if err != nil {
		return "down", "tcp: " + errKind(err)
	}
	conn.Close()
	return "up", "tcp connect ok"
}

func probeHTTP(rawurl string, timeout time.Duration, expect []int, insecure bool) (string, string) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}} //nolint:gosec // opt-in per probe
	client := &http.Client{Timeout: timeout, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(rawurl)
	if err != nil {
		return "down", "http: " + errKind(err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if len(expect) == 0 {
		expect = []int{200}
	}
	for _, code := range expect {
		if resp.StatusCode == code {
			return "up", fmt.Sprintf("http %d", resp.StatusCode)
		}
	}
	return "down", fmt.Sprintf("http %d not in %v", resp.StatusCode, expect)
}

func probeDNS(server, qname string, timeout time.Duration) (string, string) {
	if qname == "" {
		qname = "example.com"
	}
	var tid [2]byte
	rand.Read(tid[:])
	pkt := []byte{tid[0], tid[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(qname, ".") {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0, 0, 1, 0, 1)
	conn, err := net.DialTimeout("udp", net.JoinHostPort(server, "53"), timeout)
	if err != nil {
		return "down", "dns: " + errKind(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		return "down", "dns: " + errKind(err)
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return "down", "dns: " + errKind(err)
	}
	if n < 12 || buf[0] != tid[0] || buf[1] != tid[1] {
		return "unknown", "dns: bad response"
	}
	rcode := buf[3] & 0x0f
	_ = binary.BigEndian
	if rcode == 0 || rcode == 3 {
		return "up", fmt.Sprintf("dns rcode %d", rcode)
	}
	return "down", fmt.Sprintf("dns rcode %d", rcode)
}

func errKind(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	msg := err.Error()
	if i := strings.LastIndex(msg, ": "); i >= 0 && len(msg)-i < 60 {
		return msg[i+2:]
	}
	if len(msg) > 60 {
		return msg[:60]
	}
	return msg
}

func probeTarget(t Target) (string, string, int) {
	start := time.Now()
	var states, details []string
	for _, p := range t.Probes {
		timeout := time.Duration(p.TimeoutSeconds) * time.Second
		if timeout == 0 {
			timeout = 3 * time.Second
		}
		var state, detail string
		switch p.Type {
		case "tcp":
			state, detail = probeTCP(p.Host, p.Port, timeout)
		case "http":
			state, detail = probeHTTP(p.URL, timeout, p.ExpectStatus, p.Insecure)
		case "dns":
			state, detail = probeDNS(p.Host, p.QName, timeout)
		default:
			state, detail = "unknown", "unknown probe type "+p.Type
		}
		states = append(states, state)
		details = append(details, detail)
	}
	latency := int(time.Since(start).Milliseconds())
	allUp := len(states) > 0
	anyDown := false
	for _, s := range states {
		if s != "up" {
			allUp = false
		}
		if s == "down" {
			anyDown = true
		}
	}
	switch {
	case allUp:
		return "up", strings.Join(details, "; "), latency
	case anyDown:
		return "down", strings.Join(details, "; "), latency
	default:
		if len(details) == 0 {
			return "unknown", "no probes", latency
		}
		return "unknown", strings.Join(details, "; "), latency
	}
}

// --------------------------------------------------------------- LAN check

func routeSourceIP(gateway string) string {
	conn, err := net.Dial("udp", net.JoinHostPort(gateway, "53"))
	if err != nil {
		return ""
	}
	defer conn.Close()
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return addr.IP.String()
	}
	return ""
}

func onHomeLAN(cfg *Config, sourceIP string) bool {
	if sourceIP == "" {
		sourceIP = routeSourceIP(cfg.LanGateway)
	}
	ip := net.ParseIP(sourceIP)
	if ip == nil {
		return false
	}
	for _, subnet := range cfg.HomeSubnets {
		_, network, err := net.ParseCIDR(subnet)
		if err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- observer

type observer struct {
	cfg          *Config
	key          ed25519.PrivateKey
	store        *store
	ml           *memberlist.Memberlist
	log          *log.Logger
	done         chan struct{}
	wg           sync.WaitGroup
	hookWG       sync.WaitGroup
	lastSnapshot int64
}

// nodeMeta is advertised over gossip so every dashboard can link to the
// dashboards of the observers currently participating.
type nodeMeta struct {
	Voter          string `json:"voter"`
	Domain         string `json:"domain"`
	Class          string `json:"class"`
	DashboardURL   string `json:"dashboard_url,omitempty"`
	DashboardLabel string `json:"dashboard_label,omitempty"`
}

// validDashboardURL accepts only absolute http/https URLs with a host and
// no embedded credentials; anything else is not rendered as a link.
func validDashboardURL(raw string) bool {
	if raw == "" || len(raw) > 512 {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") &&
		u.Host != "" && u.User == nil
}

func (c *Config) dashboardLink() (string, string) {
	linkURL, label := c.DashboardURL, c.DashboardLabel
	if entry, ok := c.Registry[c.Voter]; ok {
		if linkURL == "" {
			linkURL = entry.DashboardURL
		}
		if label == "" {
			label = entry.DashboardLabel
		}
	}
	if !validDashboardURL(linkURL) {
		return "", ""
	}
	if label == "" {
		label = c.Voter
	}
	return linkURL, label
}

// memberlist Delegate implementation (on store via observer wrapper).
type delegate struct{ o *observer }

func (d *delegate) NodeMeta(limit int) []byte {
	entry := d.o.cfg.Registry[d.o.cfg.Voter]
	linkURL, label := d.o.cfg.dashboardLink()
	meta, _ := json.Marshal(nodeMeta{
		Voter: d.o.cfg.Voter, Domain: entry.Domain, Class: entry.Class,
		DashboardURL: linkURL, DashboardLabel: label})
	if len(meta) > limit {
		return nil
	}
	return meta
}

func (d *delegate) NotifyMsg(msg []byte) {
	d.o.store.acceptGossip(msg, time.Now())
}

func (d *delegate) GetBroadcasts(overhead, limit int) [][]byte {
	return d.o.store.broadcasts.GetBroadcasts(overhead, limit)
}

func (d *delegate) LocalState(join bool) []byte {
	raw, _ := json.Marshal(d.o.store.syncState())
	return raw
}

func (d *delegate) MergeRemoteState(buf []byte, join bool) {
	now := time.Now()
	var st syncState
	if err := json.Unmarshal(buf, &st); err == nil &&
		(len(st.Observations) > 0 || len(st.Proposals) > 0) {
		d.o.store.mergeSyncState(st, now)
		return
	}
	// Older observers send a bare observation array.
	var envs []Envelope
	if err := json.Unmarshal(buf, &envs); err != nil {
		return
	}
	for _, env := range envs {
		d.o.store.accept(env, now, false)
	}
}

type eventDelegate struct{ o *observer }

func (e *eventDelegate) NotifyJoin(n *memberlist.Node) {
	e.o.log.Printf("gossip join %s %s", n.Name, n.Address())
	if e.o.store.history != nil {
		e.o.store.history.record(HistoryEvent{Type: "member", Voter: n.Name,
			State: "join", Detail: n.Address()})
	}
}
func (e *eventDelegate) NotifyLeave(n *memberlist.Node) {
	e.o.log.Printf("gossip leave %s %s", n.Name, n.Address())
	if e.o.store.history != nil {
		e.o.store.history.record(HistoryEvent{Type: "member", Voter: n.Name,
			State: "leave", Detail: n.Address()})
	}
}
func (e *eventDelegate) NotifyUpdate(n *memberlist.Node) {}

func newObserver(cfg *Config) (*observer, error) {
	key, err := cfg.privateKey()
	if err != nil {
		return nil, err
	}
	entry, ok := cfg.Registry[cfg.Voter]
	if !ok {
		return nil, fmt.Errorf("voter %q not in registry", cfg.Voter)
	}
	pubRaw, err := decodeKeyMaterial(entry.PublicKey)
	if err != nil || !ed25519.PublicKey(pubRaw).Equal(key.Public()) {
		return nil, fmt.Errorf("private_key does not match registry public_key for %q", cfg.Voter)
	}
	o := &observer{cfg: cfg, key: key, store: newStore(cfg),
		log: log.New(os.Stderr, "observer ", log.LstdFlags), done: make(chan struct{})}
	return o, nil
}

func (o *observer) start() error {
	cfg := o.cfg
	if err := o.store.loadMaintenanceState(); err != nil {
		o.log.Printf("maintenance state load: %v (continuing empty)", err)
	}
	advertise := cfg.AdvertiseAddr
	if advertise == "auto-lan" {
		advertise = routeSourceIP(cfg.LanGateway)
	}
	bind := cfg.BindAddr
	if bind == "" {
		bind = "0.0.0.0"
	}
	mlCfg := memberlist.DefaultLANConfig()
	mlCfg.Name = cfg.Voter
	mlCfg.BindAddr = bind
	mlCfg.BindPort = cfg.GossipPort
	if advertise != "" {
		mlCfg.AdvertiseAddr = advertise
		mlCfg.AdvertisePort = cfg.GossipPort
	}
	mlCfg.Delegate = &delegate{o}
	mlCfg.Events = &eventDelegate{o}
	mlCfg.LogOutput = o.log.Writer()
	mlCfg.PushPullInterval = 30 * time.Second
	mlCfg.ProbeInterval = 2 * time.Second
	mlCfg.GossipInterval = 500 * time.Millisecond
	if cfg.ClusterKey != "" {
		raw, err := decodeKeyMaterial(cfg.ClusterKey)
		if err != nil || (len(raw) != 16 && len(raw) != 24 && len(raw) != 32) {
			return fmt.Errorf("cluster_key must decode to 16/24/32 bytes")
		}
		mlCfg.SecretKey = raw
	}
	ml, err := memberlist.Create(mlCfg)
	if err != nil {
		return err
	}
	o.ml = ml
	o.store.membersFn = ml.NumMembers
	if len(cfg.Peers) > 0 {
		if n, err := ml.Join(cfg.Peers); err != nil {
			o.log.Printf("gossip join reached %d peers: %v (will keep probing; push/pull on rejoin)", n, err)
		} else {
			o.log.Printf("gossip joined %d peers, members=%d", n, ml.NumMembers())
		}
	}
	// Periodic rejoin so a node that started before its peers (or was
	// partitioned) converges without a restart.
	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-o.done:
				return
			case <-ticker.C:
				if len(cfg.Peers) > 0 && ml.NumMembers() <= 1 {
					ml.Join(cfg.Peers)
				}
			}
		}
	}()
	// Probe loop.
	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		o.probeRound()
		ticker := time.NewTicker(time.Duration(cfg.IntervalSeconds) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-o.done:
				return
			case <-ticker.C:
				o.probeRound()
			}
		}
	}()
	// Evaluation ticker so sustained timers advance without queries.
	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-o.done:
				return
			case <-ticker.C:
				now := time.Now()
				for target := range cfg.Targets {
					o.store.decision(target, now)
				}
				o.maintenanceTick(now)
				if now.Unix()-o.lastSnapshot >= int64(cfg.history().SnapshotSeconds) {
					o.lastSnapshot = now.Unix()
					o.snapshotHistory(now)
				}
			}
		}
	}()
	for _, bindAddr := range cfg.DashboardBinds {
		o.wg.Add(1)
		go func(addr string) {
			defer o.wg.Done()
			srv := &http.Server{Addr: addr, Handler: o.httpHandler()}
			go func() {
				<-o.done
				srv.Close()
			}()
			o.log.Printf("dashboard/status on http://%s/dashboard", addr)
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				o.log.Printf("dashboard %s: %v", addr, err)
			}
		}(bindAddr)
	}
	if err := o.startWitnessListener(); err != nil {
		return err
	}
	o.lastSnapshot = time.Now().Unix()
	go o.snapshotHistory(time.Now())
	return nil
}

func (o *observer) stop() {
	if o.store.history != nil {
		o.store.history.flush()
	}
	close(o.done)
	if o.ml != nil {
		o.ml.Leave(3 * time.Second)
		o.ml.Shutdown()
	}
	o.wg.Wait()
	o.hookWG.Wait()
}

func (o *observer) probeRound() {
	cfg := o.cfg
	lanOnly := cfg.LanOnly || cfg.Class == "client" ||
		cfg.Registry[cfg.Voter].Class == "client"
	offLAN := lanOnly && !onHomeLAN(cfg, "")
	now := time.Now()
	names := make([]string, 0, len(cfg.Targets))
	for name := range cfg.Targets {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		var state, detail string
		var latency int
		if offLAN {
			state, detail = "unknown", "off home LAN; abstaining"
		} else {
			state, detail, latency = probeTarget(cfg.Targets[name])
		}
		nonce := make([]byte, 8)
		rand.Read(nonce)
		env := signEnvelope(o.key, Payload{V: version, Voter: cfg.Voter,
			Target: name, State: state, Detail: detail, LatencyMS: latency,
			TS: float64(now.Unix()), Nonce: hex.EncodeToString(nonce)})
		o.store.accept(env, now, true)
	}
}

// -------------------------------------------------------------------- HTTP

type MemberView struct {
	Name           string `json:"name"`
	Address        string `json:"address"`
	Meta           string `json:"meta,omitempty"`
	DashboardURL   string `json:"dashboard_url,omitempty"`
	DashboardLabel string `json:"dashboard_label,omitempty"`
}

type Status struct {
	Node             string              `json:"node"`
	Epoch            int64               `json:"epoch"`
	Members          []MemberView        `json:"members"`
	RegisteredVoters []string            `json:"registered_voters"`
	Targets          map[string]Decision `json:"targets"`
	Accepted         int64               `json:"accepted_observations"`
	Rejected         int64               `json:"rejected_observations"`
	Maintenance      []MaintenanceView   `json:"maintenance"`
	MaintenanceEpoch int64               `json:"maintenance_epoch"`
	History          map[string]any      `json:"history,omitempty"`
	VoteTTLSeconds   int                 `json:"vote_ttl_seconds"`
	SustainedSeconds int                 `json:"sustained_seconds"`
}

func (o *observer) status() Status {
	now := time.Now()
	rules := o.cfg.rules()
	st := Status{Node: o.cfg.Voter, Targets: map[string]Decision{},
		VoteTTLSeconds: rules.VoteTTLSeconds, SustainedSeconds: rules.SustainedSeconds}
	for target := range o.cfg.Targets {
		st.Targets[target] = o.store.decision(target, now)
	}
	for voter := range o.cfg.Registry {
		st.RegisteredVoters = append(st.RegisteredVoters, voter)
	}
	sort.Strings(st.RegisteredVoters)
	if o.ml != nil {
		for _, m := range o.ml.Members() {
			mv := MemberView{Name: m.Name, Address: m.Address(), Meta: string(m.Meta)}
			var meta nodeMeta
			if err := json.Unmarshal(m.Meta, &meta); err == nil &&
				validDashboardURL(meta.DashboardURL) {
				mv.DashboardURL = meta.DashboardURL
				mv.DashboardLabel = meta.DashboardLabel
			}
			// Registry fallback: links still work for peers that have not
			// advertised a dashboard URL in gossip metadata yet.
			if mv.DashboardURL == "" {
				if entry, ok := o.cfg.Registry[m.Name]; ok &&
					validDashboardURL(entry.DashboardURL) {
					mv.DashboardURL = entry.DashboardURL
					mv.DashboardLabel = entry.DashboardLabel
				}
			}
			if mv.DashboardURL != "" && mv.DashboardLabel == "" {
				mv.DashboardLabel = m.Name
			}
			st.Members = append(st.Members, mv)
		}
		sort.Slice(st.Members, func(i, j int) bool {
			return st.Members[i].Name < st.Members[j].Name
		})
	}
	st.History = o.store.history.stats()
	st.Maintenance = o.store.maintenanceViews(now)
	st.MaintenanceEpoch, _ = o.store.maintenanceEpoch()
	o.store.mu.Lock()
	st.Epoch = o.store.epoch
	st.Accepted = o.store.accepted
	st.Rejected = o.store.rejected
	o.store.mu.Unlock()
	return st
}

// renderDashboard is chart/table-first: KPI cards, weighted target bars,
// vote-age bars, voter/member tables, drop-voter simulator. Minimal prose.
func renderDashboard(st Status) string { return renderDashboardEvents(st, nil) }

func renderDashboardEvents(st Status, events []HistoryEvent) string {
	names := make([]string, 0, len(st.Targets))
	for name := range st.Targets {
		names = append(names, name)
	}
	sort.Strings(names)
	ttl := st.VoteTTLSeconds
	if ttl < 1 {
		ttl = 90
	}
	type voterAgg struct {
		view                      VoterView
		up, down, unknown, maxAge int
	}
	voters := map[string]*voterAgg{}
	domains := map[string]bool{}
	upSustained, downSustained, hold := 0, 0, 0
	for _, name := range names {
		d := st.Targets[name]
		switch d.Verdict {
		case "majority_up_sustained":
			upSustained++
		case "majority_down_sustained":
			downSustained++
		default:
			hold++
		}
		for _, dom := range d.Domains {
			domains[dom] = true
		}
		for _, v := range d.Voters {
			a := voters[v.Voter]
			if a == nil {
				a = &voterAgg{view: v}
				voters[v.Voter] = a
			}
			switch v.State {
			case "up":
				a.up++
			case "down":
				a.down++
			default:
				a.unknown++
			}
			if v.AgeSeconds > a.maxAge {
				a.maxAge = v.AgeSeconds
			}
		}
	}
	voterNames := make([]string, 0, len(voters))
	for n := range voters {
		voterNames = append(voterNames, n)
	}
	sort.Strings(voterNames)
	pct := func(part, total float64) float64 {
		if total <= 0 {
			return 0
		}
		return 100 * part / total
	}
	esc := html.EscapeString
	var b strings.Builder
	b.WriteString("<!doctype html><html lang='en'><head><meta charset='utf-8'>" +
		"<meta name='viewport' content='width=device-width,initial-scale=1'>" +
		"<title>Cluster Quorum</title><style>" +
		":root{color-scheme:dark;--bg:#0b1020;--card:#141b31;--line:#263154;--tx:#e8ecf8;--mut:#93a0c2;" +
		"--up:#2fbf71;--down:#e5484d;--unk:#5b6a8c;--acc:#5b8cff}" +
		"*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);" +
		"font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}" +
		"main{max-width:1180px;margin:0 auto;padding:18px 16px 32px}" +
		"header{display:flex;flex-wrap:wrap;gap:8px;align-items:baseline;justify-content:space-between}" +
		"h1{font-size:22px;margin:0}h2{font-size:15px;margin:0 0 10px;color:var(--mut);" +
		"text-transform:uppercase;letter-spacing:.06em}.sub{color:var(--mut);font-size:12px}" +
		".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:14px 0}" +
		".kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px}" +
		".kpi b{display:block;font-size:26px;line-height:1.1}.kpi span{color:var(--mut);font-size:12px}" +
		".grid{display:grid;grid-template-columns:1fr;gap:12px}@media(min-width:900px){.grid{grid-template-columns:3fr 2fr}}" +
		".card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px;margin-bottom:12px}" +
		"table{width:100%;border-collapse:collapse;font-size:13px}" +
		"th{color:var(--mut);text-align:left;font-weight:600;padding:6px 8px;border-bottom:1px solid var(--line)}" +
		"td{padding:6px 8px;border-bottom:1px solid #1c2547;vertical-align:middle}" +
		"tr:last-child td{border-bottom:0}.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}" +
		".bar{display:flex;height:14px;min-width:140px;border-radius:4px;overflow:hidden;background:var(--unk)}" +
		".bar i{display:block;height:100%}.bu{background:var(--up)}.bd{background:var(--down)}.bk{background:var(--unk)}" +
		".agebar{height:10px;min-width:100px;border-radius:4px;background:#1c2547;overflow:hidden}" +
		".agebar i{display:block;height:100%;background:var(--acc)}" +
		".pill{display:inline-block;padding:1px 8px;border-radius:99px;font-size:11px;white-space:nowrap}" +
		".p-up{background:#123626;color:#5eeaa0}.p-down{background:#3d1620;color:#ff8a8e}.p-hold{background:#2a3352;color:#b9c4e4}" +
		".legend{color:var(--mut);font-size:12px;margin-top:8px}.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin:0 4px 0 10px}" +
		"select{background:#0e1530;color:var(--tx);border:1px solid var(--line);border-radius:8px;padding:6px}" +
		".sim{display:flex;flex-wrap:wrap;gap:8px;align-items:center}.sim b{font-size:16px}" +
		"details{color:var(--mut);font-size:12px}summary{cursor:pointer}" +
		".peers{display:flex;flex-wrap:wrap;gap:6px}.peers a{color:var(--tx);text-decoration:none;" +
		"border:1px solid var(--line);border-radius:99px;padding:3px 12px;font-size:13px;background:var(--card)}" +
		".peers a:hover{border-color:var(--acc)}.peers a[aria-current]{background:#1d2c57;border-color:var(--acc);font-weight:600}" +
		"td a{color:var(--acc);text-decoration:none}td a:hover{text-decoration:underline}" +
		"</style></head><body><main>")
	b.WriteString("<header><h1>Cluster Quorum</h1>")
	// Peer dashboard links: one per participating gossip member that
	// advertises a dashboard URL; the current node is marked.
	peers := make([]MemberView, 0, len(st.Members))
	for _, m := range st.Members {
		if validDashboardURL(m.DashboardURL) {
			peers = append(peers, m)
		}
	}
	sort.Slice(peers, func(i, j int) bool {
		li, lj := peers[i].DashboardLabel, peers[j].DashboardLabel
		if li == "" {
			li = peers[i].Name
		}
		if lj == "" {
			lj = peers[j].Name
		}
		return li < lj
	})
	if len(peers) > 0 {
		b.WriteString("<nav class='peers' aria-label='Peer dashboards'>")
		for _, m := range peers {
			label := m.DashboardLabel
			if label == "" {
				label = m.Name
			}
			current := ""
			if m.Name == st.Node {
				current = " aria-current='page'"
			}
			fmt.Fprintf(&b, "<a href='%s'%s title='%s'>%s</a>",
				esc(m.DashboardURL), current, esc(m.Name), esc(label))
		}
		b.WriteString("</nav>")
	}
	b.WriteString("</header>")
	// KPI cards
	fmt.Fprintf(&b, "<section class='kpis'>"+
		"<div class='kpi'><b>%d/%d</b><span>targets majority-up sustained</span></div>"+
		"<div class='kpi'><b>%d</b><span>majority-down sustained</span></div>"+
		"<div class='kpi'><b>%d</b><span>hold / no majority</span></div>"+
		"<div class='kpi'><b>%d</b><span>gossip members</span></div>"+
		"<div class='kpi'><b>%d</b><span>fresh voters</span></div>"+
		"<div class='kpi'><b>%d</b><span>failure domains</span></div>"+
		"<div class='kpi'><b>%d</b><span>epoch</span></div>"+
		"<div class='kpi'><b>%d</b><span>rejected observations</span></div></section>",
		upSustained, len(names), downSustained, hold, len(st.Members),
		len(voterNames), len(domains), st.Epoch, st.Rejected)
	b.WriteString("<div class='grid'><div>")
	// Targets: weighted stacked bars
	b.WriteString("<section class='card'><h2>Targets &mdash; weighted votes</h2><table>" +
		"<tr><th>Target</th><th>Verdict</th><th>Up / down weight</th><th class='num'>Weight</th></tr>")
	for _, name := range names {
		d := st.Targets[name]
		unk := d.TotalWeight - d.UpWeight - d.DownWeight
		if unk < 0 {
			unk = 0
		}
		pill := "p-hold"
		if d.Verdict == "majority_up_sustained" {
			pill = "p-up"
		} else if d.Verdict == "majority_down_sustained" {
			pill = "p-down"
		}
		fmt.Fprintf(&b, "<tr><td><b>%s</b></td><td><span class='pill %s'>%s</span></td>"+
			"<td><div class='bar' title='up %.1f%% down %.1f%% other %.1f%%'>"+
			"<i class='bu' style='width:%.1f%%'></i><i class='bd' style='width:%.1f%%'></i>"+
			"<i class='bk' style='width:%.1f%%'></i></div></td>"+
			"<td class='num'>up %g / down %g of %g</td></tr>",
			esc(name), pill, esc(d.Verdict),
			pct(d.UpWeight, d.TotalWeight), pct(d.DownWeight, d.TotalWeight), pct(unk, d.TotalWeight),
			pct(d.UpWeight, d.TotalWeight), pct(d.DownWeight, d.TotalWeight), pct(unk, d.TotalWeight),
			d.UpWeight, d.DownWeight, d.TotalWeight)
	}
	b.WriteString("</table><div class='legend'><i class='bu'></i>up<i class='bd'></i>down<i class='bk'></i>unknown/abstain</div></section>")
	// Maintenance proposals: status + ready-weight bars + vote counts.
	if len(st.Maintenance) > 0 {
		fmt.Fprintf(&b, "<section class='card'><h2>Maintenance &mdash; epoch %d</h2><table>"+
			"<tr><th>Kind / target</th><th>Status</th><th>Window (UTC)</th><th>Ready weight</th><th class='num'>Votes</th></tr>",
			st.MaintenanceEpoch)
		for _, m := range st.Maintenance {
			pill := "p-hold"
			switch m.Status {
			case "approved_scheduled", "trigger_due", "executing", "maintenance_active", "completed":
				pill = "p-up"
			case "postponed", "expired", "execution_failed":
				pill = "p-down"
			}
			win := time.Unix(m.WindowStart, 0).UTC().Format("01-02 15:04") + "&ndash;" +
				time.Unix(m.WindowEnd, 0).UTC().Format("15:04")
			fmt.Fprintf(&b, "<tr><td><b>%s</b> %s<div class='sub'>%s &rarr; %s &middot; epoch %d</div></td>"+
				"<td><span class='pill %s'>%s</span></td><td class='num'>%s</td>"+
				"<td><div class='bar' title='ready %.1f%%'><i class='bu' style='width:%.1f%%'></i>"+
				"<i class='bk' style='width:%.1f%%'></i></div></td>"+
				"<td class='num'>%d/%d ready<br>%g/%g wt</td></tr>",
				esc(m.Kind), esc(m.Target), esc(strings.Join(m.Services, ", ")),
				esc(m.PreferredStandby), m.Epoch, pill, esc(m.Status), win,
				pct(m.ReadyWeight, m.TotalWeight), pct(m.ReadyWeight, m.TotalWeight),
				pct(m.TotalWeight-m.ReadyWeight, m.TotalWeight),
				m.ReadyVotes, m.FreshVotes, m.ReadyWeight, m.TotalWeight)
		}
		b.WriteString("</table></section>")
	}
	// Drop-voter simulator (client-side, from embedded decisions)
	raw, _ := json.Marshal(st.Targets)
	b.WriteString("<section class='card'><h2>Drop-voter simulator</h2><div class='sim'>" +
		"<select id='sim-target'>")
	for _, name := range names {
		fmt.Fprintf(&b, "<option>%s</option>", esc(name))
	}
	b.WriteString("</select><span>drop</span><select id='sim-drop'><option value=''>none</option>")
	for _, n := range voterNames {
		fmt.Fprintf(&b, "<option>%s</option>", esc(n))
	}
	b.WriteString("</select><b id='sim-out'></b></div>" +
		"<div class='legend'>Weights only; sustained/veto rules not simulated.</div></section>")
	fmt.Fprintf(&b, "<script>var T=%s;", strings.ReplaceAll(string(raw), "</", "<\\/"))
	b.WriteString("function sim(){var t=T[document.getElementById('sim-target').value]," +
		"drop=document.getElementById('sim-drop').value,up=0,down=0;" +
		"(t.voters||[]).forEach(function(v){if(v.voter===drop)return;" +
		"if(v.state==='up')up+=v.weight;else if(v.state==='down')down+=v.weight;});" +
		"var tot=up+down,verdict='hold';" +
		"if(tot>0&&up>tot/2)verdict='majority up';else if(tot>0&&down>tot/2)verdict='majority down';" +
		"document.getElementById('sim-out').textContent=verdict+' \\u00b7 up '+up+' / down '+down+' of '+tot;}" +
		"document.getElementById('sim-target').onchange=sim;" +
		"document.getElementById('sim-drop').onchange=sim;sim();</script>")
	b.WriteString("</div><div>")
	// Voters: freshness bars + table
	fmt.Fprintf(&b, "<section class='card'><h2>Voters &mdash; vote age vs %ds TTL</h2><table>"+
		"<tr><th>Voter</th><th>Age</th><th class='num'>s</th></tr>", ttl)
	for _, n := range voterNames {
		a := voters[n]
		w := pct(float64(a.maxAge), float64(ttl))
		if w > 100 {
			w = 100
		}
		fmt.Fprintf(&b, "<tr><td><b>%s</b><div class='sub'>%s &middot; %s &middot; w%g</div></td>"+
			"<td><div class='agebar' title='%.1f%% of TTL'><i style='width:%.1f%%'></i></div></td>"+
			"<td class='num'>%d/%d</td></tr>",
			esc(n), esc(a.view.Class), esc(a.view.Domain), a.view.Weight, w, w, a.maxAge, ttl)
	}
	b.WriteString("</table></section>")
	b.WriteString("<section class='card'><h2>Voter states</h2><table>" +
		"<tr><th>Voter</th><th class='num'>Up</th><th class='num'>Down</th><th class='num'>Unknown</th></tr>")
	for _, n := range voterNames {
		a := voters[n]
		fmt.Fprintf(&b, "<tr><td>%s</td><td class='num'>%d</td><td class='num'>%d</td><td class='num'>%d</td></tr>",
			esc(n), a.up, a.down, a.unknown)
	}
	b.WriteString("</table></section>")
	// Members
	b.WriteString("<section class='card'><h2>Gossip members</h2><table>" +
		"<tr><th>Member</th><th>Address</th></tr>")
	for _, m := range st.Members {
		name := esc(m.Name)
		if validDashboardURL(m.DashboardURL) {
			name = fmt.Sprintf("<a href='%s'>%s</a>", esc(m.DashboardURL), name)
		}
		fmt.Fprintf(&b, "<tr><td>%s</td><td class='num'>%s</td></tr>",
			name, esc(m.Address))
	}
	b.WriteString("</table>")
	if len(st.RegisteredVoters) > 0 {
		fmt.Fprintf(&b, "<details><summary>Registered voters (%d)</summary>%s</details>",
			len(st.RegisteredVoters), esc(strings.Join(st.RegisteredVoters, ", ")))
	}
	b.WriteString("</section></div></div>")
	b.WriteString(eventHistorySection(events))
	b.WriteString("<script>setTimeout(function(){if(!(window.__ehDirty&&window.__ehDirty()))location.reload()},15000)</script></main></body></html>")
	return b.String()
}

func (o *observer) httpHandler() http.Handler {
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, code int, v any) {
		raw, _ := json.Marshal(v)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		w.Write(raw)
	}
	dashboard := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, renderDashboardEvents(o.status(), o.store.history.query(historyQuery{From: time.Now().Add(-48 * time.Hour).Unix(), Limit: 10000})))
	}
	mux.HandleFunc("/", dashboard)
	mux.HandleFunc("/dashboard", dashboard)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "node": o.cfg.Voter,
			"members": o.ml.NumMembers()})
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, o.status())
	})
	mux.HandleFunc("/decision", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("target")
		if _, ok := o.cfg.Targets[target]; !ok {
			writeJSON(w, 404, map[string]string{"error": "unknown target"})
			return
		}
		writeJSON(w, 200, o.store.decision(target, time.Now()))
	})
	mux.HandleFunc("/maintenance", func(w http.ResponseWriter, r *http.Request) {
		epoch, completed := o.store.maintenanceEpoch()
		writeJSON(w, 200, map[string]any{
			"enabled": o.cfg.maintenance().Enabled, "epoch": epoch,
			"completed_epoch": completed,
			"proposals":       o.store.maintenanceViews(time.Now())})
	})
	// Signed submissions; the Ed25519 signature is the authentication.
	submit := func(decode func([]byte) bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				writeJSON(w, 405, map[string]string{"error": "POST only"})
				return
			}
			raw, err := io.ReadAll(io.LimitReader(r.Body, 65536))
			if err != nil || !decode(raw) {
				writeJSON(w, 409, map[string]string{"error": "rejected: invalid, stale, replayed, or conflicting"})
				return
			}
			writeJSON(w, 202, map[string]any{"accepted": true,
				"proposals": o.store.maintenanceViews(time.Now())})
		}
	}
	mux.HandleFunc("/maintenance/propose", submit(func(raw []byte) bool {
		var sp SignedProposal
		return json.Unmarshal(raw, &sp) == nil &&
			o.store.acceptProposal(sp, time.Now(), true)
	}))
	mux.HandleFunc("/maintenance/vote", submit(func(raw []byte) bool {
		var sv SignedReadinessVote
		return json.Unmarshal(raw, &sv) == nil &&
			o.store.acceptReadinessVote(sv, time.Now(), true)
	}))
	o.historyHandlers(mux, writeJSON)
	mux.HandleFunc("/maintenance/member-back", submit(func(raw []byte) bool {
		var sb SignedMemberBack
		return json.Unmarshal(raw, &sb) == nil &&
			o.store.acceptMemberBack(sb, time.Now(), true)
	}))
	return mux
}

// --------------------------------------------------------------------- CLI

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: observer <run|keygen|cluster-keygen|probe-once|decision|propose-maintenance|member-back|maintenance|history>")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("private_key (seed, keep secret): %s\n",
			base64.StdEncoding.EncodeToString(priv.Seed()))
		fmt.Printf("public_key (registry): %s\n",
			base64.StdEncoding.EncodeToString(pub))
	case "cluster-keygen":
		key := make([]byte, 32)
		rand.Read(key)
		fmt.Println(hex.EncodeToString(key))
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		configPath := fs.String("config", "", "observer config JSON")
		fs.Parse(os.Args[2:])
		cfg, err := loadConfig(*configPath)
		if err != nil {
			log.Fatal(err)
		}
		o, err := newObserver(cfg)
		if err != nil {
			log.Fatal(err)
		}
		if err := o.start(); err != nil {
			log.Fatal(err)
		}
		o.log.Printf("observer %s up, gossip %s:%d, peers %v",
			cfg.Voter, cfg.BindAddr, cfg.GossipPort, cfg.Peers)
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		o.stop()
	case "probe-once":
		fs := flag.NewFlagSet("probe-once", flag.ExitOnError)
		configPath := fs.String("config", "", "observer config JSON")
		fs.Parse(os.Args[2:])
		cfg, err := loadConfig(*configPath)
		if err != nil {
			log.Fatal(err)
		}
		names := make([]string, 0, len(cfg.Targets))
		for name := range cfg.Targets {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			state, detail, ms := probeTarget(cfg.Targets[name])
			fmt.Printf("%s: %s (%s, %dms)\n", name, state, detail, ms)
		}
	case "decision":
		os.Exit(decisionCLI(os.Args[2:]))
	case "propose-maintenance":
		os.Exit(proposeCLI(os.Args[2:]))
	case "member-back":
		os.Exit(memberBackCLI(os.Args[2:]))
	case "maintenance":
		os.Exit(maintenanceCLI(os.Args[2:]))
	case "history":
		os.Exit(historyCLI(os.Args[2:]))
	default:
		fmt.Fprintln(os.Stderr, "usage: observer <run|keygen|cluster-keygen|probe-once|decision|propose-maintenance|member-back|maintenance|history>")
		os.Exit(2)
	}
}

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// decisionCLI queries one or more observers. Exit 0 only if at least one
// observer reports the required sustained majority and none reports the
// opposite sustained majority. Unreachable observers are skipped; if none
// answer, exit 2 (hold).
func decisionCLI(args []string) int {
	fs := flag.NewFlagSet("decision", flag.ExitOnError)
	var urls stringList
	fs.Var(&urls, "url", "observer base URL (repeatable)")
	target := fs.String("target", "", "target name")
	require := fs.String("require", "", "down|up")
	fs.Parse(args)
	if len(urls) == 0 || *target == "" || (*require != "down" && *require != "up") {
		fmt.Fprintln(os.Stderr, "decision needs --url (repeatable), --target, --require down|up")
		return 2
	}
	answered, eligible, opposite := 0, false, false
	client := &http.Client{Timeout: 10 * time.Second}
	for _, base := range urls {
		u := strings.TrimRight(base, "/") + "/decision?target=" + url.QueryEscape(*target)
		resp, err := client.Get(u)
		if err != nil {
			fmt.Printf("%s unreachable (%s)\n", base, errKind(err))
			continue
		}
		var d Decision
		err = json.NewDecoder(resp.Body).Decode(&d)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			fmt.Printf("%s bad response\n", base)
			continue
		}
		answered++
		raw, _ := json.MarshalIndent(d, "", "  ")
		fmt.Printf("%s %s\n", base, raw)
		if *require == "down" {
			eligible = eligible || d.FailoverEligible
			opposite = opposite || d.FailbackEligible
		} else {
			eligible = eligible || d.FailbackEligible
			opposite = opposite || d.FailoverEligible
		}
	}
	if answered == 0 {
		fmt.Println("no observer reachable; no majority proven, current primary stays primary")
		return 2
	}
	if eligible && opposite {
		fmt.Println("observers disagree on sustained majority; holding")
		return 1
	}
	if eligible {
		return 0
	}
	return 1
}

// ------------------------------------------------------- maintenance CLI

func postSigned(url string, v any) int {
	raw, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(raw))
	if url == "" {
		return 0
	}
	resp, err := http.Post(strings.TrimRight(url, "/"), "application/json",
		strings.NewReader(string(raw)))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
	fmt.Printf("%s %s\n", resp.Status, body)
	if resp.StatusCode != 202 {
		return 1
	}
	return 0
}

// proposeCLI signs a maintenance or failback proposal with this node's
// key and prints it, or POSTs it to an observer with --url.
func proposeCLI(args []string) int {
	fs := flag.NewFlagSet("propose-maintenance", flag.ExitOnError)
	configPath := fs.String("config", "", "observer config JSON (signing key)")
	kind := fs.String("kind", "maintenance", "maintenance|failback")
	target := fs.String("target", "", "target member/host")
	standby := fs.String("standby", "", "preferred standby voter")
	parent := fs.String("parent", "", "parent proposal ID (failback)")
	start := fs.String("start", "", "window start RFC3339")
	end := fs.String("end", "", "window end RFC3339")
	epoch := fs.Int64("epoch", 0, "proposal epoch (must exceed completed epoch)")
	reason := fs.String("reason", "", "reason")
	override := fs.Bool("override", false, "operator override (planned only)")
	fencing := fs.Bool("fencing-proven", false, "fencing proven (required with --override)")
	url := fs.String("url", "", "observer base URL to POST to")
	var services stringList
	fs.Var(&services, "service", "service name (repeatable)")
	fs.Parse(args)
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	key, err := cfg.privateKey()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	startT, err1 := time.Parse(time.RFC3339, *start)
	endT, err2 := time.Parse(time.RFC3339, *end)
	if err1 != nil || err2 != nil || *target == "" || *standby == "" ||
		len(services) == 0 || *epoch <= 0 {
		fmt.Fprintln(os.Stderr, "need --target --standby --service --start --end --epoch")
		return 2
	}
	now := time.Now()
	p := MaintenanceProposal{
		V: maintenanceVersion, Kind: *kind, Proposer: cfg.Voter,
		Target: *target, Services: services, PreferredStandby: *standby,
		ParentID: *parent, WindowStart: startT.Unix(), WindowEnd: endT.Unix(),
		Epoch: *epoch, Nonce: randomNonce(), IssuedAt: now.Unix(),
		ExpiresAt: startT.Unix(), Override: *override,
		FencingProven: *fencing, Reason: *reason,
	}
	postURL := ""
	if *url != "" {
		postURL = strings.TrimRight(*url, "/") + "/maintenance/propose"
	}
	return postSigned(postURL, signProposal(key, p))
}

func memberBackCLI(args []string) int {
	fs := flag.NewFlagSet("member-back", flag.ExitOnError)
	configPath := fs.String("config", "", "observer config JSON (signing key)")
	proposal := fs.String("proposal", "", "maintenance proposal ID")
	healthySince := fs.String("healthy-since", "", "healthy since RFC3339 (default now)")
	url := fs.String("url", "", "observer base URL to POST to")
	fs.Parse(args)
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	key, err := cfg.privateKey()
	if err != nil || *proposal == "" {
		fmt.Fprintln(os.Stderr, "need --config and --proposal")
		return 2
	}
	now := time.Now()
	since := now
	if *healthySince != "" {
		if since, err = time.Parse(time.RFC3339, *healthySince); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}
	r := MemberBackReport{V: maintenanceVersion, ProposalID: *proposal,
		Member: cfg.Voter, HealthySince: since.Unix(), TS: now.Unix(),
		Nonce: randomNonce()}
	postURL := ""
	if *url != "" {
		postURL = strings.TrimRight(*url, "/") + "/maintenance/member-back"
	}
	return postSigned(postURL, signMemberBack(key, r))
}

func maintenanceCLI(args []string) int {
	fs := flag.NewFlagSet("maintenance", flag.ExitOnError)
	url := fs.String("url", "", "observer base URL")
	fs.Parse(args)
	if *url == "" {
		fmt.Fprintln(os.Stderr, "need --url")
		return 2
	}
	resp, err := http.Get(strings.TrimRight(*url, "/") + "/maintenance")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	fmt.Println(string(body))
	if resp.StatusCode != 200 {
		return 1
	}
	return 0
}
