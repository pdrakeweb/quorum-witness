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

var classWeights = map[string]int{"observer": 3, "server": 2, "client": 1}

// ------------------------------------------------------------------ config

type RegistryEntry struct {
	Domain    string `json:"domain"`
	Class     string `json:"class"`
	Weight    int    `json:"weight,omitempty"`
	PublicKey string `json:"public_key"` // base64 Ed25519 public key
}

func (e RegistryEntry) effectiveWeight() int {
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
	MinFreshVoters   int     `json:"min_fresh_voters"`
	MinDomains       int     `json:"min_domains"`
	MajorityFraction float64 `json:"majority_fraction"`
	VoteTTLSeconds   int     `json:"vote_ttl_seconds"`
	SustainedSeconds int     `json:"sustained_seconds"`
	VetoDomains      []string `json:"veto_domains,omitempty"`
}

func defaultRules() Rules {
	return Rules{MinFreshVoters: 3, MinDomains: 2, MajorityFraction: 0.5,
		VoteTTLSeconds: 90, SustainedSeconds: 90}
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
	IntervalSeconds int                      `json:"interval_seconds,omitempty"`
	LanOnly         bool                     `json:"lan_only,omitempty"`
	HomeSubnets     []string                 `json:"home_subnets,omitempty"`
	LanGateway      string                   `json:"lan_gateway,omitempty"`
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

type Envelope struct {
	Payload   Payload `json:"payload"`
	Signature string  `json:"signature"` // base64 Ed25519
}

func signEnvelope(key ed25519.PrivateKey, p Payload) Envelope {
	raw, _ := json.Marshal(p)
	return Envelope{Payload: p,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))}
}

// Vote is a verified observation enriched from the local registry. Domain,
// class and weight always come from the registry, never from the wire.
type Vote struct {
	Voter  string  `json:"voter"`
	Domain string  `json:"domain"`
	Class  string  `json:"class"`
	Weight int     `json:"weight"`
	State  string  `json:"state"`
	TS     float64 `json:"ts"`
	Detail string  `json:"detail,omitempty"`
}

// ------------------------------------------------------------------- store

type store struct {
	mu             sync.Mutex
	cfg            *Config
	rules          Rules
	obs            map[string]map[string]Envelope // target -> voter -> envelope
	nonces         map[string]string              // voter:nonce -> payload hash
	majoritySince  map[string]time.Time
	majorityState  map[string]string
	epoch          int64
	broadcasts     *memberlist.TransmitLimitedQueue
	membersFn      func() int
	accepted       int64
	rejected       int64
}

func newStore(cfg *Config) *store {
	s := &store{cfg: cfg, rules: cfg.rules(),
		obs:           map[string]map[string]Envelope{},
		nonces:        map[string]string{},
		majoritySince: map[string]time.Time{},
		majorityState: map[string]string{}}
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
	pubRaw, err := decodeKeyMaterial(entry.PublicKey)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		s.reject()
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil {
		s.reject()
		return false
	}
	raw, _ := json.Marshal(p)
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
	s.nonces[nonceKey] = hash
	byVoter := s.obs[p.Target]
	if byVoter == nil {
		byVoter = map[string]Envelope{}
		s.obs[p.Target] = byVoter
	}
	if cur, exists := byVoter[p.Voter]; exists && cur.Payload.TS >= p.TS {
		s.mu.Unlock()
		return false // duplicate or older observation
	}
	byVoter[p.Voter] = env
	s.accepted++
	// Prune nonce cache opportunistically.
	if len(s.nonces) > 4096 {
		s.nonces = map[string]string{nonceKey: hash}
	}
	s.mu.Unlock()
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
	Voter      string `json:"voter"`
	Domain     string `json:"domain"`
	Class      string `json:"class"`
	Weight     int    `json:"weight"`
	State      string `json:"state"`
	AgeSeconds int    `json:"age_seconds"`
}

type Decision struct {
	Target           string      `json:"target"`
	Verdict          string      `json:"verdict"`
	Majority         string      `json:"majority,omitempty"`
	Sustained        bool        `json:"sustained"`
	FailoverEligible bool        `json:"failover_eligible"`
	FailbackEligible bool        `json:"failback_eligible"`
	FreshVoters      int         `json:"fresh_voters"`
	DecisiveVoters   int         `json:"decisive_voters"`
	UpVotes          int         `json:"up_votes"`
	DownVotes        int         `json:"down_votes"`
	UpWeight         int         `json:"up_weight"`
	DownWeight       int         `json:"down_weight"`
	TotalWeight      int         `json:"total_weight"`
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
	upW, downW := 0, 0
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
		case total > 0 && float64(downW)/float64(total) > rules.MajorityFraction:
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
				if contains(rules.VetoDomains, v.Domain) && v.Class != "client" {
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
		case total > 0 && float64(upW)/float64(total) > rules.MajorityFraction:
			majority = "up"
		default:
			d.Reasons = append(d.Reasons, fmt.Sprintf(
				"no weighted majority: %d down / %d up of %d weight; current primary stays primary",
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
	cfg   *Config
	key   ed25519.PrivateKey
	store *store
	ml    *memberlist.Memberlist
	log   *log.Logger
	done  chan struct{}
	wg    sync.WaitGroup
}

// memberlist Delegate implementation (on store via observer wrapper).
type delegate struct{ o *observer }

func (d *delegate) NodeMeta(limit int) []byte {
	entry := d.o.cfg.Registry[d.o.cfg.Voter]
	meta, _ := json.Marshal(map[string]string{
		"voter": d.o.cfg.Voter, "domain": entry.Domain, "class": entry.Class})
	if len(meta) > limit {
		return nil
	}
	return meta
}

func (d *delegate) NotifyMsg(msg []byte) {
	var env Envelope
	if err := json.Unmarshal(msg, &env); err == nil {
		d.o.store.accept(env, time.Now(), false)
	}
}

func (d *delegate) GetBroadcasts(overhead, limit int) [][]byte {
	return d.o.store.broadcasts.GetBroadcasts(overhead, limit)
}

func (d *delegate) LocalState(join bool) []byte {
	raw, _ := json.Marshal(d.o.store.allEnvelopes())
	return raw
}

func (d *delegate) MergeRemoteState(buf []byte, join bool) {
	var envs []Envelope
	if err := json.Unmarshal(buf, &envs); err != nil {
		return
	}
	now := time.Now()
	for _, env := range envs {
		d.o.store.accept(env, now, false)
	}
}

type eventDelegate struct{ o *observer }

func (e *eventDelegate) NotifyJoin(n *memberlist.Node) {
	e.o.log.Printf("gossip join %s %s", n.Name, n.Address())
}
func (e *eventDelegate) NotifyLeave(n *memberlist.Node) {
	e.o.log.Printf("gossip leave %s %s", n.Name, n.Address())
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
	return nil
}

func (o *observer) stop() {
	close(o.done)
	if o.ml != nil {
		o.ml.Leave(3 * time.Second)
		o.ml.Shutdown()
	}
	o.wg.Wait()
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
	Name    string `json:"name"`
	Address string `json:"address"`
	Meta    string `json:"meta,omitempty"`
}

type Status struct {
	Node             string              `json:"node"`
	Epoch            int64               `json:"epoch"`
	Members          []MemberView        `json:"members"`
	RegisteredVoters []string            `json:"registered_voters"`
	Targets          map[string]Decision `json:"targets"`
	Accepted         int64               `json:"accepted_observations"`
	Rejected         int64               `json:"rejected_observations"`
}

func (o *observer) status() Status {
	now := time.Now()
	st := Status{Node: o.cfg.Voter, Targets: map[string]Decision{}}
	for target := range o.cfg.Targets {
		st.Targets[target] = o.store.decision(target, now)
	}
	for voter := range o.cfg.Registry {
		st.RegisteredVoters = append(st.RegisteredVoters, voter)
	}
	sort.Strings(st.RegisteredVoters)
	if o.ml != nil {
		for _, m := range o.ml.Members() {
			st.Members = append(st.Members, MemberView{Name: m.Name,
				Address: m.Address(), Meta: string(m.Meta)})
		}
	}
	o.store.mu.Lock()
	st.Epoch = o.store.epoch
	st.Accepted = o.store.accepted
	st.Rejected = o.store.rejected
	o.store.mu.Unlock()
	return st
}

func renderDashboard(st Status) string {
	names := make([]string, 0, len(st.Targets))
	for name := range st.Targets {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("<!doctype html><title>Quorum</title>" +
		"<meta http-equiv='refresh' content='15'>" +
		"<h1>Quorum (gossip, no aggregator)</h1>")
	fmt.Fprintf(&b, "<p>Node <b>%s</b> &middot; members %d &middot; epoch %d &middot; "+
		"weights: observer 3, server 2, client 1 (clients abstain off home LAN)</p>",
		html.EscapeString(st.Node), len(st.Members), st.Epoch)
	b.WriteString("<table border=1 cellspacing=0 cellpadding=6>" +
		"<tr><th>Target</th><th>Verdict</th><th>Up weight</th><th>Weight</th><th>Voters</th></tr>")
	for _, name := range names {
		d := st.Targets[name]
		total := d.TotalWeight
		if total < 1 {
			total = 1
		}
		upPct := 100 * d.UpWeight / total
		var voters []string
		for _, v := range d.Voters {
			voters = append(voters, fmt.Sprintf("%s(%s/%d:%s %ds)",
				v.Voter, v.Class, v.Weight, v.State, v.AgeSeconds))
		}
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td>"+
			"<td><div style='background:#c33;height:14px;width:220px'>"+
			"<div style='background:#2a2;height:14px;width:%d%%'></div></div></td>"+
			"<td>up %d / down %d of %d</td><td>%s</td></tr>",
			html.EscapeString(name), html.EscapeString(d.Verdict), upPct,
			d.UpWeight, d.DownWeight, d.TotalWeight,
			html.EscapeString(strings.Join(voters, ", ")))
	}
	b.WriteString("</table><h2>Members</h2><ul>")
	for _, m := range st.Members {
		fmt.Fprintf(&b, "<li>%s %s %s</li>", html.EscapeString(m.Name),
			html.EscapeString(m.Address), html.EscapeString(m.Meta))
	}
	b.WriteString("</ul>")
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
		io.WriteString(w, renderDashboard(o.status()))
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
	return mux
}

// --------------------------------------------------------------------- CLI

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: observer <run|keygen|cluster-keygen|probe-once|decision>")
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
	default:
		fmt.Fprintln(os.Stderr, "usage: observer <run|keygen|cluster-keygen|probe-once|decision>")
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
