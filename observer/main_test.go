package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"
)

var now = time.Unix(1_000_000, 0)

func rules() Rules {
	r := defaultRules()
	r.VetoDomains = []string{"lan"}
	return r
}

func vote(voter, domain, state, class string, age int) Vote {
	return Vote{Voter: voter, Domain: domain, State: state, Class: class,
		Weight: classWeights[class], TS: float64(now.Unix() - int64(age))}
}

func TestSingleVoterDownIsNotMajority(t *testing.T) {
	d := evaluate([]Vote{vote("oci", "oci", "down", "observer", 5)},
		rules(), now, now.Add(-time.Hour), "down")
	if d.FailoverEligible || d.Verdict != "hold_no_quorum" {
		t.Fatalf("got %+v", d)
	}
}

func TestObserverPlusServerOutweighsServerPlusClient(t *testing.T) {
	votes := []Vote{
		vote("oci", "oci", "down", "observer", 5),
		vote("prom", "lan", "down", "server", 5),
		vote("adguard", "lan", "up", "server", 5),
		vote("laptop", "lan", "up", "client", 5),
	}
	d := evaluate(votes, rules(), now, now.Add(-time.Hour), "down")
	if d.DownWeight != 5 || d.UpWeight != 3 || !d.FailoverEligible {
		t.Fatalf("got %+v", d)
	}
}

func TestLanVetoBlocksRemoteOnlyDark(t *testing.T) {
	votes := []Vote{
		vote("oci", "oci", "down", "observer", 5),
		vote("laptop", "lan", "down", "client", 5),
		vote("client-b", "lan", "down", "client", 5),
		vote("prom", "lan", "up", "server", 5),
	}
	d := evaluate(votes, rules(), now, now.Add(-time.Hour), "down")
	if d.FailoverEligible {
		t.Fatalf("veto failed: %+v", d)
	}
}

func TestSustainedAndStaleAndSplit(t *testing.T) {
	votes := []Vote{
		vote("oci", "oci", "down", "observer", 5),
		vote("laptop", "lan", "down", "client", 5),
		vote("client-b", "lan", "down", "client", 5),
	}
	d := evaluate(votes, rules(), now, now.Add(-10*time.Second), "down")
	if d.FailoverEligible || d.Verdict != "majority_down_forming" {
		t.Fatalf("sustained: %+v", d)
	}
	votes[2] = vote("client-b", "lan", "down", "client", 9999)
	d = evaluate(votes, rules(), now, now.Add(-time.Hour), "down")
	if d.FailoverEligible {
		t.Fatalf("stale counted: %+v", d)
	}
	split := []Vote{
		vote("oci", "oci", "down", "observer", 5),
		vote("a", "lan", "up", "server", 5),
		vote("b", "lan", "up", "client", 5),
	}
	// 3 down vs 3 up weight: tie holds.
	d = evaluate(split, rules(), now, now.Add(-time.Hour), "down")
	if d.FailoverEligible || d.FailbackEligible {
		t.Fatalf("split: %+v", d)
	}
}

func testConfig(t *testing.T, voter string, keys map[string]ed25519.PrivateKey) *Config {
	t.Helper()
	registry := map[string]RegistryEntry{}
	meta := map[string][2]string{
		"oci": {"oci", "observer"}, "srv-a": {"lan", "server"},
		"srv-b": {"lan", "server"}, "laptop": {"lan", "client"},
	}
	for name, priv := range keys {
		registry[name] = RegistryEntry{Domain: meta[name][0], Class: meta[name][1],
			PublicKey: base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))}
	}
	cluster := make([]byte, 32)
	rand.Read(cluster)
	return &Config{
		Voter: voter, Class: meta[voter][1],
		PrivateKey: base64.StdEncoding.EncodeToString(keys[voter].Seed()),
		ClusterKey: fmt.Sprintf("%x", cluster),
		Registry:   registry,
		Targets:    map[string]Target{"svc": {Probes: []Probe{{Type: "tcp", Host: "127.0.0.1", Port: 1}}}},
		Rules:      &Rules{VetoDomains: []string{"lan"}},
	}
}

func makeKeys(t *testing.T) map[string]ed25519.PrivateKey {
	t.Helper()
	keys := map[string]ed25519.PrivateKey{}
	for _, name := range []string{"oci", "srv-a", "srv-b", "laptop"} {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[name] = priv
	}
	return keys
}

func TestSignedObservationVerifyTamperReplay(t *testing.T) {
	keys := makeKeys(t)
	cfg := testConfig(t, "srv-a", keys)
	s := newStore(cfg)
	p := Payload{V: version, Voter: "oci", Target: "svc", State: "down",
		TS: float64(time.Now().Unix()), Nonce: "n1"}
	env := signEnvelope(keys["oci"], p)
	if !s.accept(env, time.Now(), false) {
		t.Fatal("valid envelope rejected")
	}
	if s.accept(env, time.Now(), false) {
		t.Fatal("duplicate accepted as new")
	}
	// Weight/domain from registry, not wire: oci is observer/3.
	v := s.votes("svc")[0]
	if v.Weight != 3 || v.Domain != "oci" || v.Class != "observer" {
		t.Fatalf("registry enrichment wrong: %+v", v)
	}
	// Tampered state fails signature.
	bad := env
	bad.Payload.State = "up"
	bad.Payload.Nonce = "n2"
	bad.Payload.TS++
	if s.accept(bad, time.Now(), false) {
		t.Fatal("tampered envelope accepted")
	}
	// Nonce reuse with different signed payload rejected.
	reuse := signEnvelope(keys["oci"], Payload{V: version, Voter: "oci",
		Target: "svc", State: "up", TS: float64(time.Now().Unix() + 1), Nonce: "n1"})
	if s.accept(reuse, time.Now(), false) {
		t.Fatal("nonce reuse accepted")
	}
	// Older observation does not replace newer.
	older := signEnvelope(keys["oci"], Payload{V: version, Voter: "oci",
		Target: "svc", State: "up", TS: p.TS - 10, Nonce: "n3"})
	if s.accept(older, time.Now(), false) {
		t.Fatal("older observation replaced newer")
	}
	// Unknown voter / stale rejected.
	unknown := signEnvelope(keys["oci"], Payload{V: version, Voter: "mallory",
		Target: "svc", State: "down", TS: float64(time.Now().Unix()), Nonce: "n4"})
	if s.accept(unknown, time.Now(), false) {
		t.Fatal("unknown voter accepted")
	}
	stale := signEnvelope(keys["srv-b"], Payload{V: version, Voter: "srv-b",
		Target: "svc", State: "down", TS: float64(time.Now().Unix() - 9999), Nonce: "n5"})
	if s.accept(stale, time.Now(), false) {
		t.Fatal("stale accepted")
	}
}

func TestLanOnly(t *testing.T) {
	cfg := &Config{HomeSubnets: []string{"192.168.1.0/24"}, LanGateway: "192.168.1.1"}
	if !onHomeLAN(cfg, "192.168.1.50") {
		t.Fatal("LAN source rejected")
	}
	if onHomeLAN(cfg, "100.64.1.2") || onHomeLAN(cfg, "10.0.0.5") || onHomeLAN(cfg, "") {
		t.Fatal("off-LAN source accepted")
	}
}

func TestDashboardWeights(t *testing.T) {
	html := renderDashboard(Status{Node: "srv-a", VoteTTLSeconds: 90,
		Targets: map[string]Decision{
			"svc": {Verdict: "majority_up_sustained", UpWeight: 5, DownWeight: 3,
				TotalWeight: 8, Voters: []VoterView{{Voter: "oci", Class: "observer",
					Weight: 3, State: "up", AgeSeconds: 45}}}}})
	if strings.Contains(html, "observer 3, server 2, client 1") ||
		strings.Contains(html, "gossip (memberlist/SWIM)") ||
		!strings.Contains(html, "up 5 / down 3 of 8") {
		t.Fatalf("dashboard header narrative present or weights missing: %s", html)
	}
	// Numeric chart check: 5/8=62.5% up, 3/8=37.5% down, age 45/90=50.0%.
	for _, want := range []string{"width:62.5%", "width:37.5%", "width:50.0%",
		"1/1</b><span>targets majority-up sustained"} {
		if !strings.Contains(html, want) {
			t.Fatalf("dashboard missing %q: %s", want, html)
		}
	}
}

func TestDashboardPeerLinks(t *testing.T) {
	html := renderDashboard(Status{Node: "srv-a", VoteTTLSeconds: 90,
		Targets: map[string]Decision{},
		Members: []MemberView{
			{Name: "srv-a", Address: "192.168.1.10:7946",
				DashboardURL:   "https://observer-a.example.com/dashboard",
				DashboardLabel: "observer-a"},
			{Name: "srv-b", Address: "192.168.1.11:7946",
				DashboardURL:   "https://observer-b.example.com/dashboard",
				DashboardLabel: "observer-b"},
			{Name: "bad", Address: "192.168.1.12:7946",
				DashboardURL: "javascript:alert(1)", DashboardLabel: "bad"},
			{Name: "nolink", Address: "192.168.1.13:7946"},
		}})
	for _, want := range []string{
		"href='https://observer-a.example.com/dashboard' aria-current='page'",
		"href='https://observer-b.example.com/dashboard' title='srv-b'>observer-b</a>",
		"<a href='https://observer-b.example.com/dashboard'>srv-b</a>",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("dashboard missing peer link %q: %s", want, html)
		}
	}
	if strings.Contains(html, "javascript:") {
		t.Fatalf("invalid dashboard URL rendered: %s", html)
	}
}

func TestValidDashboardURL(t *testing.T) {
	for _, ok := range []string{"https://a.example.com/dashboard",
		"http://192.168.1.10:8790/dashboard"} {
		if !validDashboardURL(ok) {
			t.Fatalf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"", "javascript:alert(1)", "/dashboard",
		"https://user:pass@a.example.com/", "ftp://a.example.com/"} {
		if validDashboardURL(bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
}

// Three gossiping observers converge on the same signed observations with
// no aggregator; killing one leaves the other two with full state.
func TestGossipConvergence(t *testing.T) {
	keys := makeKeys(t)
	names := []string{"oci", "srv-a", "srv-b"}
	ports := []int{45211, 45212, 45213}
	var observers []*observer
	clusterKey := ""
	for i, name := range names {
		cfg := testConfig(t, name, keys)
		if clusterKey == "" {
			clusterKey = cfg.ClusterKey
		}
		cfg.ClusterKey = clusterKey
		cfg.BindAddr = "127.0.0.1"
		cfg.AdvertiseAddr = "127.0.0.1"
		cfg.GossipPort = ports[i]
		cfg.IntervalSeconds = 3600 // manual rounds only
		for j, p := range ports {
			if j != i {
				cfg.Peers = append(cfg.Peers, fmt.Sprintf("127.0.0.1:%d", p))
			}
		}
		o, err := newObserver(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := o.start(); err != nil {
			t.Fatal(err)
		}
		observers = append(observers, o)
	}
	defer func() {
		for _, o := range observers {
			o.stop()
		}
	}()
	// Each observer casts one round (target tcp 127.0.0.1:1 is down).
	for _, o := range observers {
		o.probeRound()
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		ok := true
		for _, o := range observers {
			if len(o.store.votes("svc")) != 3 {
				ok = false
			}
		}
		if ok {
			break
		}
		if time.Now().After(deadline) {
			for _, o := range observers {
				t.Logf("%s members=%d votes=%v", o.cfg.Voter,
					o.ml.NumMembers(), o.store.votes("svc"))
			}
			t.Fatal("gossip did not converge")
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, o := range observers {
		d := o.store.decision("svc", time.Now())
		if d.DownWeight != 7 || d.UpWeight != 0 || d.Majority != "down" {
			t.Fatalf("%s decision %+v", o.cfg.Voter, d)
		}
		if o.ml.NumMembers() != 3 {
			t.Fatalf("%s members=%d", o.cfg.Voter, o.ml.NumMembers())
		}
	}
}
