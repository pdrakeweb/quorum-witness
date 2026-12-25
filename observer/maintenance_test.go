package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// maintStore builds a store with maintenance enabled, min 2 fresh
// voters / 2 domains (the 3-observer topology), target srv-a.
func maintStore(t *testing.T, voter string, keys map[string]ed25519.PrivateKey) *store {
	t.Helper()
	cfg := testConfig(t, voter, keys)
	cfg.Rules = &Rules{MinFreshVoters: 2, MinDomains: 2, VetoDomains: []string{"lan"}}
	cfg.Targets["srv-a"] = Target{Probes: []Probe{{Type: "tcp", Host: "127.0.0.1", Port: 1}}}
	dry := true
	cfg.Maintenance = &MaintenanceConfig{
		Enabled: true, OverrideVoters: []string{"operator"},
		ExecuteLeadSeconds: 900, HealthSoakSeconds: 600,
		StandbySyncMaxAgeSeconds: 900, HookDryRun: &dry,
	}
	// Operator identity: weight 0, never probes or readiness-votes.
	if _, ok := keys["operator"]; !ok {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys["operator"] = priv
	}
	cfg.Registry["operator"] = RegistryEntry{Domain: "lan", Class: "operator",
		PublicKey: base64.StdEncoding.EncodeToString(
			keys["operator"].Public().(ed25519.PublicKey))}
	return newStore(cfg)
}

func maintProposal(base time.Time, epoch int64) MaintenanceProposal {
	return MaintenanceProposal{
		V: maintenanceVersion, Kind: "maintenance", Proposer: "srv-a",
		Target: "srv-a", Services: []string{"svc-a", "svc-b"},
		PreferredStandby: "srv-b",
		WindowStart:      base.Add(time.Hour).Unix(),
		WindowEnd:        base.Add(2 * time.Hour).Unix(),
		Epoch:            epoch, Nonce: "m1", IssuedAt: base.Unix(),
		ExpiresAt: base.Add(time.Hour).Unix(), Reason: "host update",
	}
}

func readyVote(id, voter string, epoch int64, ts time.Time, ready bool) ReadinessVote {
	checks := ReadinessChecks{QuorumMajority: true, StandbySyncFresh: ready,
		FencingProven: true, NoConflict: true}
	return ReadinessVote{
		V: maintenanceVersion, ProposalID: id, Voter: voter, Ready: ready,
		Checks: checks, StandbySyncAgeSeconds: 60, Epoch: epoch,
		TS: ts.Unix(), Nonce: "v-" + voter + "-" + ts.Format("150405"),
	}
}

func viewByID(t *testing.T, s *store, id string, now time.Time) MaintenanceView {
	t.Helper()
	for _, v := range s.maintenanceViews(now) {
		if v.ID == id {
			return v
		}
	}
	t.Fatalf("proposal %s not in views", id)
	return MaintenanceView{}
}

func TestProposalVoteApprovalAndSuppression(t *testing.T) {
	keys := makeKeys(t)
	s := maintStore(t, "srv-b", keys)
	base := time.Now()
	p := maintProposal(base, 1)
	sp := signProposal(keys["srv-a"], p)
	if !s.acceptProposal(sp, base, false) {
		t.Fatal("valid proposal rejected")
	}
	if s.acceptProposal(sp, base, false) {
		t.Fatal("duplicate proposal accepted as new")
	}
	// oci (3) + srv-b (2) ready = 5/5, 2 voters, 2 domains: approved.
	for _, voter := range []string{"oci", "srv-b"} {
		v := readyVote(p.ID(), voter, 1, base.Add(time.Minute), true)
		if !s.acceptReadinessVote(signReadinessVote(keys[voter], v), base.Add(time.Minute), false) {
			t.Fatalf("vote from %s rejected", voter)
		}
	}
	view := viewByID(t, s, p.ID(), base.Add(2*time.Minute))
	if view.Status != "approved_scheduled" || view.ReadyWeight != 5 || view.TotalWeight != 5 {
		t.Fatalf("view %+v", view)
	}
	if epoch, _ := s.maintenanceEpoch(); epoch != 1 {
		t.Fatalf("maintenance epoch %d, want 1", epoch)
	}
	// At trigger time the failure verdict is suppressed even with a
	// sustained down majority.
	trigger := base.Add(time.Hour - 900*time.Second)
	for _, voter := range []string{"oci", "srv-b"} {
		env := signEnvelope(keys[voter], Payload{V: version, Voter: voter,
			Target: "srv-a", State: "down", TS: float64(trigger.Unix()),
			Nonce: "d-" + voter})
		s.accept(env, trigger, false)
	}
	s.decision("srv-a", trigger)
	d := s.decision("srv-a", trigger.Add(100*time.Second))
	if !d.Maintenance || d.Verdict != "maintenance_hold" || d.FailoverEligible {
		t.Fatalf("suppression failed: %+v", d)
	}
	if v := viewByID(t, s, p.ID(), trigger); v.Status != "trigger_due" {
		t.Fatalf("status at trigger %q", v.Status)
	}
}

func TestProposalExpiryAndReplay(t *testing.T) {
	keys := makeKeys(t)
	s := maintStore(t, "srv-b", keys)
	base := time.Now()
	p := maintProposal(base, 1)
	p.ExpiresAt = base.Add(10 * time.Minute).Unix()
	if !s.acceptProposal(signProposal(keys["srv-a"], p), base, false) {
		t.Fatal("proposal rejected")
	}
	// Tampered signature rejected.
	bad := signProposal(keys["srv-a"], maintProposal(base, 2))
	bad.Proposal.Nonce = "m2"
	bad.Proposal.Services = []string{"other"}
	if s.acceptProposal(bad, base, false) {
		t.Fatal("tampered proposal accepted")
	}
	// Nonce reuse with different payload rejected.
	reuse := maintProposal(base, 1)
	reuse.Reason = "different"
	if s.acceptProposal(signProposal(keys["srv-a"], reuse), base, false) {
		t.Fatal("nonce reuse accepted")
	}
	// Vote cast after expiry rejected; proposal expires unapproved.
	late := base.Add(11 * time.Minute)
	v := readyVote(p.ID(), "oci", 1, late, true)
	if s.acceptReadinessVote(signReadinessVote(keys["oci"], v), late, false) {
		t.Fatal("post-expiry vote accepted")
	}
	if view := viewByID(t, s, p.ID(), late); view.Status != "expired" {
		t.Fatalf("status %q, want expired", view.Status)
	}
	// Past window at issue time is not planned maintenance.
	past := maintProposal(base, 2)
	past.Nonce = "m3"
	past.WindowStart = base.Add(-time.Minute).Unix()
	if s.acceptProposal(signProposal(keys["srv-a"], past), base, false) {
		t.Fatal("past-window proposal accepted")
	}
}

func TestNoMajorityHoldPostpone(t *testing.T) {
	keys := makeKeys(t)
	s := maintStore(t, "srv-b", keys)
	base := time.Now()
	p := maintProposal(base, 1)
	s.acceptProposal(signProposal(keys["srv-a"], p), base, false)
	// srv-b ready (2), oci not ready (3): ready 2/5, no majority.
	at := base.Add(time.Minute)
	s.acceptReadinessVote(signReadinessVote(keys["srv-b"],
		readyVote(p.ID(), "srv-b", 1, at, true)), at, false)
	s.acceptReadinessVote(signReadinessVote(keys["oci"],
		readyVote(p.ID(), "oci", 1, at, false)), at, false)
	view := viewByID(t, s, p.ID(), at)
	if view.Status != "proposed" || !strings.Contains(strings.Join(view.Reasons, " "), "hold") {
		t.Fatalf("view %+v", view)
	}
	// Window arrives without majority: postponed, never trigger_due.
	view = viewByID(t, s, p.ID(), base.Add(time.Hour+time.Minute))
	if view.Status != "postponed" {
		t.Fatalf("status %q, want postponed", view.Status)
	}
	// Single-domain ready votes cannot approve either.
	s2 := maintStore(t, "srv-b", keys)
	s2.acceptProposal(signProposal(keys["srv-a"], p), base, false)
	for _, voter := range []string{"srv-a", "srv-b"} {
		s2.acceptReadinessVote(signReadinessVote(keys[voter],
			readyVote(p.ID(), voter, 1, at, true)), at, false)
	}
	if view := viewByID(t, s2, p.ID(), at); view.Status == "approved_scheduled" {
		t.Fatalf("single-domain approval: %+v", view)
	}
}

func TestConflictingProposals(t *testing.T) {
	keys := makeKeys(t)
	s := maintStore(t, "srv-b", keys)
	base := time.Now()
	p1 := maintProposal(base, 1)
	p2 := maintProposal(base, 1)
	p2.Nonce = "m2"
	p2.IssuedAt = base.Add(time.Minute).Unix()
	p2.PreferredStandby = "oci"
	s.acceptProposal(signProposal(keys["srv-a"], p1), base, false)
	s.acceptProposal(signProposal(keys["srv-a"], p2), base.Add(time.Minute), false)
	at := base.Add(2 * time.Minute)
	for _, voter := range []string{"oci", "srv-b"} {
		s.acceptReadinessVote(signReadinessVote(keys[voter],
			readyVote(p1.ID(), voter, 1, at, true)), at, false)
		s.acceptReadinessVote(signReadinessVote(keys[voter],
			readyVote(p2.ID(), voter, 1, at, true)), at, false)
	}
	if v := viewByID(t, s, p1.ID(), at); v.Status != "approved_scheduled" {
		t.Fatalf("earlier proposal status %q", v.Status)
	}
	v2 := viewByID(t, s, p2.ID(), at)
	if v2.Status == "approved_scheduled" ||
		!strings.Contains(strings.Join(v2.Reasons, " "), "conflicts") {
		t.Fatalf("conflicting proposal not blocked: %+v", v2)
	}
}

func TestOperatorOverridePlannedOnly(t *testing.T) {
	keys := makeKeys(t)
	s := maintStore(t, "srv-b", keys)
	base := time.Now()
	// Override without fencing proven: rejected.
	p := maintProposal(base, 1)
	p.Proposer = "operator"
	p.Override = true
	if s.acceptProposal(signProposal(keys["operator"], p), base, false) {
		t.Fatal("override without fencing accepted")
	}
	// Override from a non-operator voter: rejected.
	p2 := maintProposal(base, 1)
	p2.Nonce = "m2"
	p2.Override = true
	p2.FencingProven = true
	if s.acceptProposal(signProposal(keys["srv-a"], p2), base, false) {
		t.Fatal("override from non-operator accepted")
	}
	// Valid override approves with no readiness votes.
	p.FencingProven = true
	if !s.acceptProposal(signProposal(keys["operator"], p), base, false) {
		t.Fatal("valid override rejected")
	}
	if v := viewByID(t, s, p.ID(), base); v.Status != "approved_scheduled" || !v.Override {
		t.Fatalf("override view %+v", v)
	}
	// Override cannot be used for failback.
	fb := maintProposal(base, 2)
	fb.Kind = "failback"
	fb.Proposer = "operator"
	fb.Nonce = "m3"
	fb.ParentID = p.ID()
	fb.Override = true
	fb.FencingProven = true
	if s.acceptProposal(signProposal(keys["operator"], fb), base, false) {
		t.Fatal("failback override accepted")
	}
}

func TestFailbackAfterSoakFullCycle(t *testing.T) {
	keys := makeKeys(t)
	s := maintStore(t, "srv-b", keys)
	base := time.Now()
	p := maintProposal(base, 1)
	s.acceptProposal(signProposal(keys["srv-a"], p), base, false)
	at := base.Add(time.Minute)
	for _, voter := range []string{"oci", "srv-b"} {
		s.acceptReadinessVote(signReadinessVote(keys[voter],
			readyVote(p.ID(), voter, 1, at, true)), at, false)
	}
	viewByID(t, s, p.ID(), at) // record approval
	// Executor (preferred standby srv-b) reports execution.
	execAt := base.Add(time.Hour - 900*time.Second)
	rep := ExecutionReport{V: maintenanceVersion, ProposalID: p.ID(),
		Executor: "srv-b", Direction: "failover", DryRun: true, OK: true,
		Epoch: 1, TS: execAt.Unix(), Nonce: "e1"}
	if !s.acceptExecution(signExecution(keys["srv-b"], rep), execAt, false) {
		t.Fatal("execution report rejected")
	}
	// Non-executor cannot report execution.
	rep2 := rep
	rep2.Executor = "oci"
	rep2.Nonce = "e2"
	if s.acceptExecution(signExecution(keys["oci"], rep2), execAt, false) {
		t.Fatal("non-executor execution accepted")
	}
	if v := viewByID(t, s, p.ID(), base.Add(90*time.Minute)); v.Status != "maintenance_active" {
		t.Fatalf("status %q, want maintenance_active", v.Status)
	}
	// Failback before member-back: rejected.
	fb := maintProposal(base.Add(2*time.Hour), 2)
	fb.Kind = "failback"
	fb.Nonce = "fb1"
	fb.ParentID = p.ID()
	fb.WindowStart = base.Add(3 * time.Hour).Unix()
	fb.WindowEnd = base.Add(4 * time.Hour).Unix()
	fb.ExpiresAt = fb.WindowStart
	if s.acceptProposal(signProposal(keys["srv-a"], fb), base.Add(2*time.Hour), false) {
		t.Fatal("failback without member-back accepted")
	}
	// Member returns at +2h; soak is 600s.
	backAt := base.Add(2 * time.Hour)
	back := MemberBackReport{V: maintenanceVersion, ProposalID: p.ID(),
		Member: "srv-a", HealthySince: backAt.Unix(), TS: backAt.Unix(), Nonce: "b1"}
	if !s.acceptMemberBack(signMemberBack(keys["srv-a"], back), backAt, false) {
		t.Fatal("member-back rejected")
	}
	if !s.acceptProposal(signProposal(keys["srv-a"], fb), backAt, false) {
		t.Fatal("failback proposal rejected after member-back")
	}
	// Readiness before soak elapses is not ready.
	mcfg := s.cfg.maintenance()
	checks, _, detail := computeReadiness(fb, true, false,
		readinessInputs{StandbySyncTS: backAt.Unix(), FencingProven: true},
		false, backAt.Add(time.Minute), mcfg)
	if checks.all() || !strings.Contains(detail, "soak") {
		t.Fatalf("pre-soak readiness %+v %q", checks, detail)
	}
	// After soak, ready majority approves failback; epoch advances.
	afterSoak := backAt.Add(11 * time.Minute)
	for _, voter := range []string{"oci", "srv-b"} {
		s.acceptReadinessVote(signReadinessVote(keys[voter],
			readyVote(fb.ID(), voter, 2, afterSoak, true)), afterSoak, false)
	}
	if v := viewByID(t, s, fb.ID(), afterSoak); v.Status != "approved_scheduled" {
		t.Fatalf("failback status %q reasons %v", v.Status, v.Reasons)
	}
	if epoch, _ := s.maintenanceEpoch(); epoch != 2 {
		t.Fatalf("epoch %d, want 2", epoch)
	}
	// Failback execution completes both proposals and the epoch.
	fbExec := ExecutionReport{V: maintenanceVersion, ProposalID: fb.ID(),
		Executor: "srv-b", Direction: "failback", DryRun: true, OK: true,
		Epoch: 2, TS: base.Add(3*time.Hour - 900*time.Second).Unix(), Nonce: "e3"}
	s.acceptExecution(signExecution(keys["srv-b"], fbExec),
		base.Add(3*time.Hour-900*time.Second), false)
	at3 := base.Add(3 * time.Hour)
	if v := viewByID(t, s, fb.ID(), at3); v.Status != "completed" {
		t.Fatalf("failback status %q", v.Status)
	}
	if v := viewByID(t, s, p.ID(), at3); v.Status != "completed" {
		t.Fatalf("parent status %q", v.Status)
	}
	if _, completed := s.maintenanceEpoch(); completed != 2 {
		t.Fatalf("completed epoch %d, want 2", completed)
	}
	// Replay of a completed-epoch proposal is rejected.
	stale := maintProposal(at3, 2)
	stale.Nonce = "m9"
	if s.acceptProposal(signProposal(keys["srv-a"], stale), at3, false) {
		t.Fatal("stale-epoch proposal accepted")
	}
}

// Three in-process observers exchanging signed messages manually:
// the simulator harness for environments where UDP gossip is blocked.
func TestMaintenanceGossipSimulator(t *testing.T) {
	keys := makeKeys(t)
	stores := map[string]*store{}
	for _, name := range []string{"oci", "srv-a", "srv-b"} {
		stores[name] = maintStore(t, name, keys)
	}
	base := time.Now()
	p := maintProposal(base, 1)
	sp := signProposal(keys["srv-a"], p)
	stores["srv-a"].acceptProposal(sp, base, false)
	// Broadcast path: wrapped gossip message to the other two.
	raw, _ := json.Marshal(gossipMsg{Proposal: &sp})
	for _, name := range []string{"oci", "srv-b"} {
		stores[name].acceptGossip(raw, base)
	}
	at := base.Add(time.Minute)
	for _, voter := range []string{"oci", "srv-b"} {
		sv := signReadinessVote(keys[voter], readyVote(p.ID(), voter, 1, at, true))
		stores[voter].acceptReadinessVote(sv, at, false)
	}
	// Push/pull path: full sync state exchange converges all three.
	for _, dst := range stores {
		for _, src := range stores {
			dst.mergeSyncState(src.syncState(), at)
		}
	}
	for name, s := range stores {
		v := viewByID(t, s, p.ID(), at)
		if v.Status != "approved_scheduled" || v.ReadyWeight != 5 {
			t.Fatalf("%s view %+v", name, v)
		}
	}
	// Bare observation envelope from an older observer still accepted.
	env := signEnvelope(keys["oci"], Payload{V: version, Voter: "oci",
		Target: "svc", State: "up", TS: float64(at.Unix()), Nonce: "old1"})
	rawEnv, _ := json.Marshal(env)
	stores["srv-a"].acceptGossip(rawEnv, at)
	if len(stores["srv-a"].votes("svc")) != 1 {
		t.Fatal("bare envelope not accepted")
	}
}

func TestReadinessFailsClosed(t *testing.T) {
	base := time.Now()
	p := maintProposal(base, 1)
	mcfg := MaintenanceConfig{StandbySyncMaxAgeSeconds: 900}
	// No readiness inputs at all: sync unknown, fencing unproven.
	checks, age, _ := computeReadiness(p, true, true, readinessInputs{}, false, base, mcfg)
	if checks.all() || age != -1 || checks.StandbySyncFresh || checks.FencingProven {
		t.Fatalf("fail-closed violated: %+v age %d", checks, age)
	}
	// Stale sync.
	checks, _, _ = computeReadiness(p, true, true,
		readinessInputs{StandbySyncTS: base.Add(-time.Hour).Unix(), FencingProven: true},
		false, base, mcfg)
	if checks.StandbySyncFresh {
		t.Fatal("stale sync counted fresh")
	}
}

func TestHookInterfaceDryRunDefault(t *testing.T) {
	keys := makeKeys(t)
	cfg := testConfig(t, "srv-b", keys)
	cfg.Maintenance = &MaintenanceConfig{Enabled: true,
		HookCommand: []string{"failoverctl.py", "--execute", "{direction}",
			"--planned", "--reason", "{reason}"},
		HookAppendServices: true}
	o, err := newObserver(cfg)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now()
	p := maintProposal(base, 1)
	args := hookArgs(cfg.maintenance(), p)
	want := "failoverctl.py --execute failover --planned --reason host update " +
		"--service svc-a --service svc-b"
	if strings.Join(args, " ") != want {
		t.Fatalf("hook args %q", strings.Join(args, " "))
	}
	rep := o.runHook(p, base)
	if !rep.DryRun || !rep.OK || !strings.Contains(rep.Detail, "dry-run") {
		t.Fatalf("dry-run default violated: %+v", rep)
	}
	env := strings.Join(hookEnv(p), "\n")
	for _, kv := range []string{"MAINTENANCE_DIRECTION=failover",
		"MAINTENANCE_TARGET=srv-a", "MAINTENANCE_EPOCH=1"} {
		if !strings.Contains(env, kv) {
			t.Fatalf("hook env missing %s", kv)
		}
	}
}

func TestMaintenancePersistenceRoundTrip(t *testing.T) {
	keys := makeKeys(t)
	s := maintStore(t, "srv-b", keys)
	path := filepath.Join(t.TempDir(), "maintenance-state.json")
	s.cfg.Maintenance.StateFile = path
	base := time.Now()
	p := maintProposal(base, 1)
	s.acceptProposal(signProposal(keys["srv-a"], p), base, false)
	at := base.Add(time.Minute)
	for _, voter := range []string{"oci", "srv-b"} {
		s.acceptReadinessVote(signReadinessVote(keys[voter],
			readyVote(p.ID(), voter, 1, at, true)), at, false)
	}
	viewByID(t, s, p.ID(), at)
	s.saveMaintenanceState()

	s2 := maintStore(t, "srv-b", keys)
	s2.cfg.Maintenance.StateFile = path
	if err := s2.loadMaintenanceState(); err != nil {
		t.Fatal(err)
	}
	v := viewByID(t, s2, p.ID(), at)
	if v.Status != "approved_scheduled" || v.ReadyWeight != 5 {
		t.Fatalf("restored view %+v", v)
	}
	if epoch, _ := s2.maintenanceEpoch(); epoch != 1 {
		t.Fatalf("restored epoch %d", epoch)
	}
}

func TestDashboardMaintenanceCard(t *testing.T) {
	base := time.Now()
	html := renderDashboard(Status{
		Node: "srv-b", VoteTTLSeconds: 90, MaintenanceEpoch: 1,
		Targets: map[string]Decision{},
		Maintenance: []MaintenanceView{{
			Kind: "maintenance", Target: "srv-a", Status: "approved_scheduled",
			Services: []string{"svc-a"}, PreferredStandby: "srv-b", Epoch: 1,
			WindowStart: base.Unix(), WindowEnd: base.Add(time.Hour).Unix(),
			ReadyWeight: 5, TotalWeight: 7, ReadyVotes: 2, FreshVotes: 3,
		}}})
	// Numeric check: ready bar 5/7 = 71.4%, remainder 28.6%.
	for _, want := range []string{"approved_scheduled", "width:71.4%",
		"width:28.6%", "2/3 ready", "epoch 1"} {
		if !strings.Contains(html, want) {
			t.Fatalf("dashboard missing %q", want)
		}
	}
}
