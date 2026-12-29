package main

// Planned-maintenance proposals, readiness votes, and failback.
//
// A signed proposal asks the quorum to approve moving services from a
// target member to a preferred standby for a maintenance window.
// Observers gossip signed readiness votes (quorum healthy, standby sync
// fresh, fencing proven, no conflicting schedule). Approval requires the
// same weighted majority as failure verdicts: minimum fresh voters,
// minimum failure domains, strict weighted majority ready. No majority
// => hold/postpone; nothing executes.
//
// Execution is delegated to an external hook command (for example a
// failover coordinator CLI) fired by the designated executor observer
// ahead of the window. The observer never moves services itself.
//
// Safety defaults: the feature is inert unless maintenance.enabled is
// set, readiness inputs fail closed when unconfigured, and the hook is
// dry-run (recorded, not executed) unless hook_dry_run is explicitly
// false. An operator override can approve a planned window without a
// readiness majority, but only from a configured override voter, only
// for a future planned window, and only with fencing proven.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const maintenanceVersion = 1

// --------------------------------------------------------------- config

type MaintenanceConfig struct {
	Enabled                  bool     `json:"enabled,omitempty"`
	OverrideVoters           []string `json:"override_voters,omitempty"`
	ExecuteLeadSeconds       int      `json:"execute_lead_seconds,omitempty"`
	HealthSoakSeconds        int      `json:"health_soak_seconds,omitempty"`
	StandbySyncMaxAgeSeconds int      `json:"standby_sync_max_age_seconds,omitempty"`
	// ReadinessFile is written by the sync/fencing tooling:
	// {"standby_sync_ts": <unix>, "fencing_proven": true}
	ReadinessFile string `json:"readiness_file,omitempty"`
	// StandbySyncFile: mtime of this file is the last successful sync.
	StandbySyncFile string `json:"standby_sync_file,omitempty"`
	// HookCommand is executed by the executor observer at trigger time.
	// Placeholders: {direction} {target} {standby} {proposal_id}
	// {epoch} {services} {reason}. Services are also appended as
	// repeated --service flags when HookAppendServices is set, and
	// always passed in the MAINTENANCE_* environment variables.
	HookCommand        []string `json:"hook_command,omitempty"`
	HookAppendServices bool     `json:"hook_append_services,omitempty"`
	HookTimeoutSeconds int      `json:"hook_timeout_seconds,omitempty"`
	// HookDryRun defaults to true; set explicitly to false to execute.
	HookDryRun *bool `json:"hook_dry_run,omitempty"`
	// StateFile persists proposals/votes/reports across restarts.
	StateFile string `json:"state_file,omitempty"`
}

func (c *Config) maintenance() MaintenanceConfig {
	m := MaintenanceConfig{
		ExecuteLeadSeconds:       900,
		HealthSoakSeconds:        600,
		StandbySyncMaxAgeSeconds: 900,
		HookTimeoutSeconds:       1800,
	}
	if c.Maintenance != nil {
		m.Enabled = c.Maintenance.Enabled
		m.OverrideVoters = c.Maintenance.OverrideVoters
		m.ReadinessFile = c.Maintenance.ReadinessFile
		m.StandbySyncFile = c.Maintenance.StandbySyncFile
		m.HookCommand = c.Maintenance.HookCommand
		m.HookAppendServices = c.Maintenance.HookAppendServices
		m.HookDryRun = c.Maintenance.HookDryRun
		m.StateFile = c.Maintenance.StateFile
		if c.Maintenance.ExecuteLeadSeconds > 0 {
			m.ExecuteLeadSeconds = c.Maintenance.ExecuteLeadSeconds
		}
		if c.Maintenance.HealthSoakSeconds > 0 {
			m.HealthSoakSeconds = c.Maintenance.HealthSoakSeconds
		}
		if c.Maintenance.StandbySyncMaxAgeSeconds > 0 {
			m.StandbySyncMaxAgeSeconds = c.Maintenance.StandbySyncMaxAgeSeconds
		}
		if c.Maintenance.HookTimeoutSeconds > 0 {
			m.HookTimeoutSeconds = c.Maintenance.HookTimeoutSeconds
		}
	}
	return m
}

func (m MaintenanceConfig) hookDryRun() bool {
	return m.HookDryRun == nil || *m.HookDryRun
}

// ---------------------------------------------------------------- types

// MaintenanceProposal is signed as-is. Kind is "maintenance" (move
// services target -> standby ahead of the window) or "failback"
// (return services after the member is back and soaked; ParentID names
// the maintenance proposal it reverses).
type MaintenanceProposal struct {
	V                int      `json:"v"`
	Kind             string   `json:"kind"`
	Proposer         string   `json:"proposer"`
	Target           string   `json:"target"`
	Services         []string `json:"services"`
	PreferredStandby string   `json:"preferred_standby"`
	ParentID         string   `json:"parent_id,omitempty"`
	WindowStart      int64    `json:"window_start"` // unix seconds
	WindowEnd        int64    `json:"window_end"`
	Epoch            int64    `json:"epoch"`
	Nonce            string   `json:"nonce"`
	IssuedAt         int64    `json:"issued_at"`
	ExpiresAt        int64    `json:"expires_at"`
	Override         bool     `json:"override,omitempty"`
	FencingProven    bool     `json:"fencing_proven,omitempty"`
	Reason           string   `json:"reason,omitempty"`
}

func (p MaintenanceProposal) ID() string { return p.Proposer + "/" + p.Nonce }

type SignedProposal struct {
	Proposal  MaintenanceProposal `json:"proposal"`
	Signature string              `json:"signature"`
}

// ReadinessChecks are the four gates an observer verifies before voting
// ready. All four must hold for Ready to be true.
type ReadinessChecks struct {
	QuorumMajority   bool `json:"quorum_majority"`
	StandbySyncFresh bool `json:"standby_sync_fresh"`
	FencingProven    bool `json:"fencing_proven"`
	NoConflict       bool `json:"no_conflict"`
}

func (c ReadinessChecks) all() bool {
	return c.QuorumMajority && c.StandbySyncFresh && c.FencingProven && c.NoConflict
}

type ReadinessVote struct {
	V                     int             `json:"v"`
	ProposalID            string          `json:"proposal_id"`
	Voter                 string          `json:"voter"`
	Ready                 bool            `json:"ready"`
	Checks                ReadinessChecks `json:"checks"`
	StandbySyncAgeSeconds int             `json:"standby_sync_age_seconds"` // -1 unknown
	Detail                string          `json:"detail,omitempty"`
	Epoch                 int64           `json:"epoch"`
	TS                    int64           `json:"ts"`
	Nonce                 string          `json:"nonce"`
}

type SignedReadinessVote struct {
	Vote      ReadinessVote `json:"vote"`
	Signature string        `json:"signature"`
}

// MemberBackReport announces the maintenance target is healthy again.
// Failback readiness requires the health soak to elapse from
// HealthySince, not from the report time.
type MemberBackReport struct {
	V            int    `json:"v"`
	ProposalID   string `json:"proposal_id"` // maintenance proposal
	Member       string `json:"member"`
	HealthySince int64  `json:"healthy_since"`
	TS           int64  `json:"ts"`
	Nonce        string `json:"nonce"`
}

type SignedMemberBack struct {
	Report    MemberBackReport `json:"report"`
	Signature string           `json:"signature"`
}

// ExecutionReport is gossiped by the executor after the hook runs (or
// would have run, in dry-run) so completion converges cluster-wide.
type ExecutionReport struct {
	V          int    `json:"v"`
	ProposalID string `json:"proposal_id"`
	Executor   string `json:"executor"`
	Direction  string `json:"direction"` // failover | failback
	DryRun     bool   `json:"dry_run"`
	OK         bool   `json:"ok"`
	Detail     string `json:"detail,omitempty"`
	Epoch      int64  `json:"epoch"`
	TS         int64  `json:"ts"`
	Nonce      string `json:"nonce"`
}

type SignedExecution struct {
	Report    ExecutionReport `json:"report"`
	Signature string          `json:"signature"`
}

// gossipMsg wraps every broadcast/push-pull payload. Bare Envelope JSON
// from older observers is still accepted on receipt.
type gossipMsg struct {
	Observation *Envelope            `json:"observation,omitempty"`
	Proposal    *SignedProposal      `json:"proposal,omitempty"`
	Vote        *SignedReadinessVote `json:"readiness_vote,omitempty"`
	MemberBack  *SignedMemberBack    `json:"member_back,omitempty"`
	Execution   *SignedExecution     `json:"execution,omitempty"`
}

type syncState struct {
	Observations []Envelope            `json:"observations,omitempty"`
	Proposals    []SignedProposal      `json:"proposals,omitempty"`
	Votes        []SignedReadinessVote `json:"readiness_votes,omitempty"`
	MemberBack   []SignedMemberBack    `json:"member_back,omitempty"`
	Executions   []SignedExecution     `json:"executions,omitempty"`
}

// maintRecord tracks locally observed transitions. Approval itself is
// derived deterministically from votes; the record only timestamps it.
type maintRecord struct {
	ApprovedAt    int64  `json:"approved_at,omitempty"`
	Postponed     string `json:"postponed,omitempty"`
	TriggerFired  bool   `json:"trigger_fired,omitempty"`
	CompletedAt   int64  `json:"completed_at,omitempty"`
	ExecutionSeen bool   `json:"execution_seen,omitempty"`
}

// MaintenanceView is the derived, dashboard/API-facing state.
type MaintenanceView struct {
	ID               string     `json:"id"`
	Kind             string     `json:"kind"`
	Status           string     `json:"status"`
	Proposer         string     `json:"proposer"`
	Target           string     `json:"target"`
	Services         []string   `json:"services"`
	PreferredStandby string     `json:"preferred_standby"`
	ParentID         string     `json:"parent_id,omitempty"`
	WindowStart      int64      `json:"window_start"`
	WindowEnd        int64      `json:"window_end"`
	TriggerAt        int64      `json:"trigger_at"`
	Epoch            int64      `json:"epoch"`
	Override         bool       `json:"override,omitempty"`
	ReadyWeight      float64    `json:"ready_weight"`
	TotalWeight      float64    `json:"total_weight"`
	ReadyVotes       int        `json:"ready_votes"`
	FreshVotes       int        `json:"fresh_votes"`
	Domains          []string   `json:"domains"`
	Votes            []VoteView `json:"votes"`
	Reasons          []string   `json:"reasons"`
	MemberBack       bool       `json:"member_back,omitempty"`
	HealthySince     int64      `json:"healthy_since,omitempty"`
	Executor         string     `json:"executor"`
}

type VoteView struct {
	Voter   string          `json:"voter"`
	Domain  string          `json:"domain"`
	Weight  float64         `json:"weight"`
	Ready   bool            `json:"ready"`
	Checks  ReadinessChecks `json:"checks"`
	AgeSecs int             `json:"age_seconds"`
	Detail  string          `json:"detail,omitempty"`
}

// ------------------------------------------------------------- signing

func signJSON(key ed25519.PrivateKey, v any) string {
	raw, _ := json.Marshal(v)
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))
}

func verifyJSON(entry RegistryEntry, v any, sigB64 string) bool {
	pubRaw, err := decodeKeyMaterial(entry.PublicKey)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	raw, _ := json.Marshal(v)
	return ed25519.Verify(ed25519.PublicKey(pubRaw), raw, sig)
}

func signProposal(key ed25519.PrivateKey, p MaintenanceProposal) SignedProposal {
	return SignedProposal{Proposal: p, Signature: signJSON(key, p)}
}
func signReadinessVote(key ed25519.PrivateKey, v ReadinessVote) SignedReadinessVote {
	return SignedReadinessVote{Vote: v, Signature: signJSON(key, v)}
}
func signMemberBack(key ed25519.PrivateKey, r MemberBackReport) SignedMemberBack {
	return SignedMemberBack{Report: r, Signature: signJSON(key, r)}
}
func signExecution(key ed25519.PrivateKey, r ExecutionReport) SignedExecution {
	return SignedExecution{Report: r, Signature: signJSON(key, r)}
}

func randomNonce() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func validName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.'
		if !ok {
			return false
		}
	}
	return true
}

// -------------------------------------------------------- store state

// initMaintenanceLocked prepares maintenance maps; caller holds no lock
// (newStore) or s.mu.
func (s *store) initMaintenance() {
	s.proposals = map[string]SignedProposal{}
	s.readiness = map[string]map[string]SignedReadinessVote{}
	s.memberBack = map[string]SignedMemberBack{}
	s.executions = map[string]SignedExecution{}
	s.maintRecords = map[string]*maintRecord{}
	s.maintNonces = map[string]string{}
}

func (s *store) maintRecordLocked(id string) *maintRecord {
	r := s.maintRecords[id]
	if r == nil {
		r = &maintRecord{}
		s.maintRecords[id] = r
	}
	return r
}

// nonceSeenLocked reports replay: same signer+nonce, different payload.
func (s *store) nonceSeenLocked(signer, nonce string, payload any) bool {
	raw, _ := json.Marshal(payload)
	hash := fmt.Sprintf("%x", raw)
	key := signer + ":" + nonce
	if prev, seen := s.maintNonces[key]; seen {
		return prev != hash
	}
	s.maintNonces[key] = hash
	if len(s.maintNonces) > 4096 {
		s.maintNonces = map[string]string{key: hash}
	}
	return false
}

func (s *store) broadcastGossip(msg gossipMsg, key string) {
	raw, _ := json.Marshal(msg)
	s.broadcasts.QueueBroadcast(&broadcastMsg{msg: raw, key: key})
}

// acceptProposal verifies and merges one signed proposal. Idempotent
// for exact duplicates. Returns true if newly stored.
func (s *store) acceptProposal(sp SignedProposal, now time.Time, rebroadcast bool) bool {
	p := sp.Proposal
	mcfg := s.cfg.maintenance()
	entry, ok := s.cfg.Registry[p.Proposer]
	if !ok || entry.Class == "witness" || p.V != maintenanceVersion ||
		!validName(p.Nonce) || !validName(p.Target) || !validName(p.PreferredStandby) {
		s.reject()
		return false
	}
	if p.Kind != "maintenance" && p.Kind != "failback" {
		s.reject()
		return false
	}
	if _, isTarget := s.cfg.Targets[p.Target]; !isTarget {
		if _, isVoter := s.cfg.Registry[p.Target]; !isVoter {
			s.reject()
			return false
		}
	}
	if _, ok := s.cfg.Registry[p.PreferredStandby]; !ok || p.PreferredStandby == p.Target {
		s.reject()
		return false
	}
	if len(p.Services) == 0 || len(p.Services) > 64 {
		s.reject()
		return false
	}
	seen := map[string]bool{}
	for _, svc := range p.Services {
		if !validName(svc) || seen[svc] {
			s.reject()
			return false
		}
		seen[svc] = true
	}
	// Window: planned only. The window must start in the future at
	// issue time, end after it starts, and last at most 7 days.
	// Expiry bounds approval; it cannot outlive the window.
	if p.WindowStart <= p.IssuedAt || p.WindowEnd <= p.WindowStart ||
		p.WindowEnd-p.WindowStart > 7*24*3600 ||
		p.ExpiresAt <= p.IssuedAt || p.ExpiresAt > p.WindowEnd ||
		p.Epoch <= 0 || len(p.Reason) > 256 {
		s.reject()
		return false
	}
	if p.IssuedAt > now.Unix()+300 {
		s.reject() // future-dated beyond clock-skew allowance
		return false
	}
	if p.Override {
		// Operator override: planned maintenance only, configured
		// override voter only, fencing must be proven.
		if p.Kind != "maintenance" || !p.FencingProven ||
			!contains(mcfg.OverrideVoters, p.Proposer) {
			s.reject()
			return false
		}
	}
	if !verifyJSON(entry, p, sp.Signature) {
		s.reject()
		return false
	}
	s.mu.Lock()
	if s.nonceSeenLocked(p.Proposer, p.Nonce, p) {
		s.mu.Unlock()
		s.reject() // nonce reuse with different payload
		return false
	}
	if p.Epoch <= s.maintCompletedEpoch {
		s.mu.Unlock()
		s.reject() // stale epoch: replay of a completed cycle
		return false
	}
	if p.Kind == "failback" {
		parent, ok := s.proposals[p.ParentID]
		if !ok || parent.Proposal.Kind != "maintenance" ||
			p.Epoch <= parent.Proposal.Epoch || p.Target != parent.Proposal.Target {
			s.mu.Unlock()
			s.reject()
			return false
		}
		if _, back := s.memberBack[p.ParentID]; !back {
			s.mu.Unlock()
			s.reject() // no member-back report yet
			return false
		}
	}
	if _, exists := s.proposals[p.ID()]; exists {
		s.mu.Unlock()
		return false // duplicate
	}
	s.proposals[p.ID()] = sp
	s.accepted++
	s.mu.Unlock()
	if rebroadcast {
		s.broadcastGossip(gossipMsg{Proposal: &sp}, "proposal/"+p.ID())
	}
	if s.history != nil {
		raw, _ := json.Marshal(p)
		s.history.record(HistoryEvent{TS: now.Unix(), Type: "proposal",
			Target: p.Target, Voter: p.Proposer, State: p.Kind,
			Detail: p.ID() + " standby=" + p.PreferredStandby, Data: raw})
	}
	s.saveMaintenanceState()
	return true
}

// acceptReadinessVote verifies and merges one signed readiness vote.
func (s *store) acceptReadinessVote(sv SignedReadinessVote, now time.Time, rebroadcast bool) bool {
	v := sv.Vote
	entry, ok := s.cfg.Registry[v.Voter]
	if !ok || (entry.Class != "observer" && entry.Class != "server") ||
		v.V != maintenanceVersion || !validName(v.Nonce) {
		s.reject()
		return false
	}
	if v.Ready != v.Checks.all() {
		s.reject() // ready must be exactly "all checks pass"
		return false
	}
	if !verifyJSON(entry, v, sv.Signature) {
		s.reject()
		return false
	}
	ttl := int64(s.rules.VoteTTLSeconds)
	if v.TS > now.Unix()+ttl || now.Unix()-v.TS > ttl {
		s.reject()
		return false
	}
	s.mu.Lock()
	prop, ok := s.proposals[v.ProposalID]
	if !ok {
		s.mu.Unlock()
		s.reject() // vote for unknown proposal; push/pull re-delivers
		return false
	}
	if v.Epoch != prop.Proposal.Epoch || v.TS > prop.Proposal.ExpiresAt {
		s.mu.Unlock()
		s.reject() // wrong epoch, or vote cast after proposal expiry
		return false
	}
	if s.nonceSeenLocked(v.Voter, v.Nonce, v) {
		s.mu.Unlock()
		s.reject()
		return false
	}
	byVoter := s.readiness[v.ProposalID]
	if byVoter == nil {
		byVoter = map[string]SignedReadinessVote{}
		s.readiness[v.ProposalID] = byVoter
	}
	if cur, exists := byVoter[v.Voter]; exists && cur.Vote.TS >= v.TS {
		s.mu.Unlock()
		return false
	}
	byVoter[v.Voter] = sv
	s.accepted++
	s.mu.Unlock()
	if rebroadcast {
		s.broadcastGossip(gossipMsg{Vote: &sv}, "vote/"+v.ProposalID+"/"+v.Voter)
	}
	if s.history != nil {
		raw, _ := json.Marshal(v)
		state := "not_ready"
		if v.Ready {
			state = "ready"
		}
		s.history.record(HistoryEvent{TS: v.TS, Type: "readiness_vote",
			Target: v.ProposalID, Voter: v.Voter, State: state,
			Detail: v.Detail, Data: raw})
	}
	return true
}

// acceptMemberBack verifies and merges one member-back report. The
// signer must be the returning member, the proposer, or an override
// voter.
func (s *store) acceptMemberBack(sb SignedMemberBack, now time.Time, rebroadcast bool) bool {
	r := sb.Report
	entry, ok := s.cfg.Registry[r.Member]
	if !ok || r.V != maintenanceVersion || !validName(r.Nonce) ||
		r.HealthySince > r.TS || r.TS > now.Unix()+300 {
		s.reject()
		return false
	}
	if !verifyJSON(entry, r, sb.Signature) {
		s.reject()
		return false
	}
	s.mu.Lock()
	prop, ok := s.proposals[r.ProposalID]
	if !ok || prop.Proposal.Kind != "maintenance" {
		s.mu.Unlock()
		s.reject()
		return false
	}
	mcfg := s.cfg.maintenance()
	if r.Member != prop.Proposal.Target && r.Member != prop.Proposal.Proposer &&
		!contains(mcfg.OverrideVoters, r.Member) {
		s.mu.Unlock()
		s.reject()
		return false
	}
	if s.nonceSeenLocked(r.Member, r.Nonce, r) {
		s.mu.Unlock()
		s.reject()
		return false
	}
	if cur, exists := s.memberBack[r.ProposalID]; exists && cur.Report.TS >= r.TS {
		s.mu.Unlock()
		return false
	}
	s.memberBack[r.ProposalID] = sb
	s.accepted++
	s.mu.Unlock()
	if rebroadcast {
		s.broadcastGossip(gossipMsg{MemberBack: &sb}, "memberback/"+r.ProposalID)
	}
	if s.history != nil {
		s.history.record(HistoryEvent{TS: r.TS, Type: "member_back",
			Target: r.ProposalID, Voter: r.Member, State: "healthy"})
	}
	s.saveMaintenanceState()
	return true
}

// acceptExecution verifies and merges one execution report. Only the
// designated executor may report execution for a proposal.
func (s *store) acceptExecution(se SignedExecution, now time.Time, rebroadcast bool) bool {
	r := se.Report
	entry, ok := s.cfg.Registry[r.Executor]
	if !ok || r.V != maintenanceVersion || !validName(r.Nonce) ||
		r.TS > now.Unix()+300 {
		s.reject()
		return false
	}
	if !verifyJSON(entry, r, se.Signature) {
		s.reject()
		return false
	}
	s.mu.Lock()
	prop, ok := s.proposals[r.ProposalID]
	if !ok || executorFor(prop.Proposal) != r.Executor || r.Epoch != prop.Proposal.Epoch {
		s.mu.Unlock()
		s.reject()
		return false
	}
	if s.nonceSeenLocked(r.Executor, r.Nonce, r) {
		s.mu.Unlock()
		s.reject()
		return false
	}
	if _, exists := s.executions[r.ProposalID]; exists {
		s.mu.Unlock()
		return false
	}
	s.executions[r.ProposalID] = se
	s.maintRecordLocked(r.ProposalID).ExecutionSeen = true
	s.accepted++
	s.mu.Unlock()
	if rebroadcast {
		s.broadcastGossip(gossipMsg{Execution: &se}, "execution/"+r.ProposalID)
	}
	if s.history != nil {
		raw, _ := json.Marshal(r)
		state := "failed"
		if r.OK {
			state = "ok"
		}
		s.history.record(HistoryEvent{TS: r.TS, Type: "execution",
			Target: r.ProposalID, Voter: r.Executor, State: state,
			Detail: r.Direction + " " + r.Detail, Data: raw})
	}
	s.saveMaintenanceState()
	return true
}

// executorFor names the one observer allowed to fire the hook: the
// preferred standby when it is a registry voter, else the proposer.
func executorFor(p MaintenanceProposal) string {
	if p.PreferredStandby != "" {
		return p.PreferredStandby
	}
	return p.Proposer
}

// ------------------------------------------------------------ evaluation

func windowsOverlap(a, b MaintenanceProposal) bool {
	return a.WindowStart < b.WindowEnd && b.WindowStart < a.WindowEnd
}

func proposalsConflict(a, b MaintenanceProposal) bool {
	if a.ID() == b.ID() || !windowsOverlap(a, b) {
		return false
	}
	if a.Target == b.Target {
		return true
	}
	for _, svc := range a.Services {
		if contains(b.Services, svc) {
			return true
		}
	}
	return false
}

// conflictBlockerLocked returns a conflicting proposal that blocks p:
// an approved/active one, or an earlier proposal (epoch, then issue
// time, then ID) still in play. Deterministic on every observer.
func (s *store) conflictBlockerLocked(p MaintenanceProposal, now time.Time) string {
	for id, sp := range s.proposals {
		other := sp.Proposal
		if !proposalsConflict(p, other) {
			continue
		}
		rec := s.maintRecords[id]
		if rec != nil && rec.CompletedAt > 0 {
			continue
		}
		if _, executed := s.executions[id]; executed {
			continue
		}
		if now.Unix() > other.WindowEnd {
			continue
		}
		earlier := other.Epoch < p.Epoch ||
			(other.Epoch == p.Epoch && other.IssuedAt < p.IssuedAt) ||
			(other.Epoch == p.Epoch && other.IssuedAt == p.IssuedAt && id < p.ID())
		approved := rec != nil && rec.ApprovedAt > 0
		if approved || earlier {
			return id
		}
	}
	return ""
}

// maintenanceViews derives every proposal's status at now. It records
// approval/postponement/completion transitions and advances the
// maintenance epoch. Safe to call repeatedly; idempotent at fixed now.
func (s *store) maintenanceViews(now time.Time) []MaintenanceView {
	mcfg := s.cfg.maintenance()
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := make([]string, 0, len(s.proposals))
	for id := range s.proposals {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var views []MaintenanceView
	var transitions []HistoryEvent
	for _, id := range ids {
		v := s.maintenanceViewLocked(id, now, mcfg)
		views = append(views, v)
		if prev := s.lastMaintStatus[id]; prev != v.Status {
			s.lastMaintStatus[id] = v.Status
			if prev != "" {
				raw, _ := json.Marshal(v)
				transitions = append(transitions, HistoryEvent{
					TS: now.Unix(), Type: "maintenance_status", Target: id,
					Voter: v.Target, State: v.Status,
					Detail: prev + " -> " + v.Status, Data: raw})
			}
		}
	}
	if views == nil {
		views = []MaintenanceView{}
	}
	hist := s.history
	s.mu.Unlock()
	if hist != nil {
		for _, e := range transitions {
			hist.record(e)
		}
	}
	s.mu.Lock()
	return views
}

func (s *store) maintenanceViewLocked(id string, now time.Time, mcfg MaintenanceConfig) MaintenanceView {
	p := s.proposals[id].Proposal
	rec := s.maintRecordLocked(id)
	triggerAt := p.WindowStart - int64(mcfg.ExecuteLeadSeconds)
	view := MaintenanceView{
		ID: id, Kind: p.Kind, Proposer: p.Proposer, Target: p.Target,
		Services: p.Services, PreferredStandby: p.PreferredStandby,
		ParentID: p.ParentID, WindowStart: p.WindowStart, WindowEnd: p.WindowEnd,
		TriggerAt: triggerAt, Epoch: p.Epoch, Override: p.Override,
		Executor: executorFor(p), Domains: []string{}, Votes: []VoteView{},
		Reasons: []string{},
	}
	if back, ok := s.memberBack[id]; ok {
		view.MemberBack = true
		view.HealthySince = back.Report.HealthySince
	}
	if p.Kind == "failback" {
		if back, ok := s.memberBack[p.ParentID]; ok {
			view.MemberBack = true
			view.HealthySince = back.Report.HealthySince
		}
	}

	// Fresh readiness votes, weighted from the registry.
	ttl := int64(s.rules.VoteTTLSeconds)
	domainSet := map[string]bool{}
	conflictVote := false
	voters := make([]string, 0, len(s.readiness[id]))
	for voter := range s.readiness[id] {
		voters = append(voters, voter)
	}
	sort.Strings(voters)
	for _, voter := range voters {
		v := s.readiness[id][voter].Vote
		if now.Unix()-v.TS > ttl || v.TS > now.Unix()+ttl {
			continue
		}
		entry := s.cfg.Registry[voter]
		w := entry.effectiveWeight()
		view.TotalWeight += w
		view.FreshVotes++
		domainSet[entry.Domain] = true
		if v.Ready {
			view.ReadyWeight += w
			view.ReadyVotes++
		}
		if !v.Checks.NoConflict {
			conflictVote = true
		}
		view.Votes = append(view.Votes, VoteView{
			Voter: voter, Domain: entry.Domain, Weight: w, Ready: v.Ready,
			Checks: v.Checks, AgeSecs: int(now.Unix() - v.TS), Detail: v.Detail})
	}
	for d := range domainSet {
		view.Domains = append(view.Domains, d)
	}
	sort.Strings(view.Domains)

	blocker := s.conflictBlockerLocked(p, now)
	approved := rec.ApprovedAt > 0
	if !approved && now.Unix() <= p.ExpiresAt && blocker == "" && !conflictVote {
		switch {
		case p.Override:
			approved = true
			view.Reasons = append(view.Reasons, "operator override, planned window, fencing proven")
		case view.FreshVotes >= s.rules.MinFreshVoters &&
			len(view.Domains) >= s.rules.MinDomains &&
			view.TotalWeight > 0 &&
			view.ReadyWeight/view.TotalWeight > s.rules.MajorityFraction:
			approved = true
		}
		if approved {
			rec.ApprovedAt = now.Unix()
			if p.Epoch > s.maintEpoch {
				s.maintEpoch = p.Epoch // epoch increments on approval
			}
		}
	}
	if !approved {
		switch {
		case blocker != "":
			view.Reasons = append(view.Reasons, "conflicts with "+blocker)
		case conflictVote:
			view.Reasons = append(view.Reasons, "readiness vote reports schedule conflict")
		case view.FreshVotes < s.rules.MinFreshVoters:
			view.Reasons = append(view.Reasons, fmt.Sprintf(
				"only %d fresh readiness voters (need %d); no majority, hold",
				view.FreshVotes, s.rules.MinFreshVoters))
		case len(view.Domains) < s.rules.MinDomains:
			view.Reasons = append(view.Reasons, fmt.Sprintf(
				"only %d failure domain(s) (need %d); no majority, hold",
				len(view.Domains), s.rules.MinDomains))
		default:
			view.Reasons = append(view.Reasons, fmt.Sprintf(
				"ready weight %g of %g is not a strict majority; hold",
				view.ReadyWeight, view.TotalWeight))
		}
	}

	exec, executed := s.executions[id]
	nowUnix := now.Unix()
	switch {
	case rec.CompletedAt > 0:
		view.Status = "completed"
	case executed && exec.Report.OK:
		// Execution proven by the executor's signed report.
		if p.Kind == "failback" {
			view.Status = "completed"
			rec.CompletedAt = nowUnix
			if p.Epoch > s.maintCompletedEpoch {
				s.maintCompletedEpoch = p.Epoch
			}
			if parent := s.maintRecords[p.ParentID]; parent != nil && parent.CompletedAt == 0 {
				parent.CompletedAt = nowUnix
			}
		} else if view.MemberBack && nowUnix > p.WindowEnd {
			view.Status = "completed"
			rec.CompletedAt = nowUnix
			if p.Epoch > s.maintCompletedEpoch {
				s.maintCompletedEpoch = p.Epoch
			}
		} else if nowUnix >= p.WindowStart && nowUnix <= p.WindowEnd {
			view.Status = "maintenance_active"
		} else if nowUnix > p.WindowEnd && !view.MemberBack {
			view.Status = "awaiting_member_back"
		} else {
			view.Status = "executing"
		}
	case executed && !exec.Report.OK:
		view.Status = "execution_failed"
		view.Reasons = append(view.Reasons, "hook failed: "+exec.Report.Detail)
	case approved && nowUnix >= triggerAt && nowUnix < p.WindowStart:
		view.Status = "trigger_due"
	case approved && nowUnix >= p.WindowStart:
		// Approved but the hook never fired ahead of the window.
		view.Status = "postponed"
		rec.Postponed = "trigger missed window start; not executing late"
		view.Reasons = append(view.Reasons, rec.Postponed)
	case approved:
		view.Status = "approved_scheduled"
	case nowUnix >= p.WindowStart:
		view.Status = "postponed"
		rec.Postponed = "no readiness majority before window; hold"
		view.Reasons = append(view.Reasons, rec.Postponed)
	case nowUnix > p.ExpiresAt:
		view.Status = "expired"
		view.Reasons = append(view.Reasons, "not approved before expiry; postponed")
	default:
		view.Status = "proposed"
	}
	return view
}

// maintenanceSuppresses reports whether an approved maintenance window
// currently suppresses the failure verdict for target: from trigger
// time (services are being moved) through window end, and while
// awaiting member-back. Planned movement must never look like an
// unplanned failure.
func (s *store) maintenanceSuppresses(target string, now time.Time) (string, bool) {
	if !s.cfg.maintenance().Enabled {
		return "", false
	}
	for _, v := range s.maintenanceViews(now) {
		if v.Target != target || v.Kind != "maintenance" {
			continue
		}
		switch v.Status {
		case "trigger_due", "executing", "maintenance_active", "awaiting_member_back":
			return v.ID, true
		}
	}
	return "", false
}

func (s *store) maintenanceEpoch() (int64, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.maintEpoch, s.maintCompletedEpoch
}

// ------------------------------------------------------------- readiness

type readinessInputs struct {
	StandbySyncTS int64 `json:"standby_sync_ts"`
	FencingProven bool  `json:"fencing_proven"`
}

func (o *observer) readReadinessInputs() readinessInputs {
	mcfg := o.cfg.maintenance()
	var in readinessInputs
	if mcfg.ReadinessFile != "" {
		if raw, err := os.ReadFile(mcfg.ReadinessFile); err == nil {
			json.Unmarshal(raw, &in)
		}
	}
	if in.StandbySyncTS == 0 && mcfg.StandbySyncFile != "" {
		if st, err := os.Stat(mcfg.StandbySyncFile); err == nil {
			in.StandbySyncTS = st.ModTime().Unix()
		}
	}
	return in
}

// computeReadiness is the pure readiness policy for one observer.
// quorumOK is the target decision majority state supplied by the
// caller; soakOK applies to failback only.
func computeReadiness(p MaintenanceProposal, quorumOK, soakOK bool,
	in readinessInputs, conflict bool, now time.Time, mcfg MaintenanceConfig) (ReadinessChecks, int, string) {
	syncAge := -1
	syncFresh := false
	if in.StandbySyncTS > 0 {
		syncAge = int(now.Unix() - in.StandbySyncTS)
		syncFresh = syncAge >= 0 && syncAge <= mcfg.StandbySyncMaxAgeSeconds
	}
	checks := ReadinessChecks{
		QuorumMajority:   quorumOK && soakOK,
		StandbySyncFresh: syncFresh,
		FencingProven:    in.FencingProven,
		NoConflict:       !conflict,
	}
	var missing []string
	if !quorumOK {
		missing = append(missing, "no quorum majority")
	}
	if !soakOK {
		missing = append(missing, "health soak not elapsed")
	}
	if !syncFresh {
		missing = append(missing, "standby sync stale/unknown")
	}
	if !in.FencingProven {
		missing = append(missing, "fencing not proven")
	}
	if conflict {
		missing = append(missing, "schedule conflict")
	}
	return checks, syncAge, strings.Join(missing, "; ")
}

// castReadinessVotes votes on every open proposal. Called from the
// evaluation ticker; re-votes when checks change or the vote ages.
func (o *observer) castReadinessVotes(now time.Time) {
	mcfg := o.cfg.maintenance()
	if !mcfg.Enabled {
		return
	}
	entry := o.cfg.Registry[o.cfg.Voter]
	if entry.Class != "observer" && entry.Class != "server" {
		return
	}
	views := o.store.maintenanceViews(now)
	in := o.readReadinessInputs()
	for _, view := range views {
		if view.Status != "proposed" && view.Status != "approved_scheduled" &&
			view.Status != "trigger_due" {
			continue
		}
		o.store.mu.Lock()
		p := o.store.proposals[view.ID].Proposal
		conflict := o.store.conflictBlockerLocked(p, now) != ""
		var last *ReadinessVote
		if byVoter := o.store.readiness[view.ID]; byVoter != nil {
			if sv, ok := byVoter[o.cfg.Voter]; ok {
				v := sv.Vote
				last = &v
			}
		}
		back, hasBack := o.store.memberBack[p.ParentID]
		o.store.mu.Unlock()

		// Quorum gate: target must be majority-up sustained (healthy
		// primary to move from, or healthy returned member for
		// failback). During maintenance_active the target is expected
		// down, but votes are only cast before execution.
		d := o.store.decision(p.Target, now)
		quorumOK := d.Majority == "up" && d.Sustained &&
			d.DecisiveVoters >= o.store.rules.MinFreshVoters &&
			len(d.Domains) >= o.store.rules.MinDomains
		soakOK := true
		if p.Kind == "failback" {
			soakOK = hasBack &&
				now.Unix()-back.Report.HealthySince >= int64(mcfg.HealthSoakSeconds)
		}
		checks, syncAge, detail := computeReadiness(p, quorumOK, soakOK, in, conflict, now, mcfg)
		if last != nil && last.Checks == checks &&
			now.Unix()-last.TS < int64(o.cfg.IntervalSeconds) {
			continue
		}
		vote := ReadinessVote{
			V: maintenanceVersion, ProposalID: view.ID, Voter: o.cfg.Voter,
			Ready: checks.all(), Checks: checks,
			StandbySyncAgeSeconds: syncAge, Detail: detail,
			Epoch: p.Epoch, TS: now.Unix(), Nonce: randomNonce(),
		}
		o.store.acceptReadinessVote(signReadinessVote(o.key, vote), now, true)
	}
}

// -------------------------------------------------------------- execution

// hookArgs builds the failoverctl hook invocation for a proposal.
func hookArgs(mcfg MaintenanceConfig, p MaintenanceProposal) []string {
	direction := "failover"
	if p.Kind == "failback" {
		direction = "failback"
	}
	repl := map[string]string{
		"{direction}": direction, "{target}": p.Target,
		"{standby}": p.PreferredStandby, "{proposal_id}": p.ID(),
		"{epoch}": fmt.Sprint(p.Epoch), "{services}": strings.Join(p.Services, ","),
		"{reason}": p.Reason,
	}
	args := make([]string, 0, len(mcfg.HookCommand)+2*len(p.Services))
	for _, a := range mcfg.HookCommand {
		for k, v := range repl {
			a = strings.ReplaceAll(a, k, v)
		}
		args = append(args, a)
	}
	if mcfg.HookAppendServices {
		for _, svc := range p.Services {
			args = append(args, "--service", svc)
		}
	}
	return args
}

func hookEnv(p MaintenanceProposal) []string {
	direction := "failover"
	if p.Kind == "failback" {
		direction = "failback"
	}
	return append(os.Environ(),
		"MAINTENANCE_PROPOSAL_ID="+p.ID(),
		"MAINTENANCE_DIRECTION="+direction,
		"MAINTENANCE_TARGET="+p.Target,
		"MAINTENANCE_STANDBY="+p.PreferredStandby,
		"MAINTENANCE_SERVICES="+strings.Join(p.Services, ","),
		fmt.Sprintf("MAINTENANCE_EPOCH=%d", p.Epoch),
		fmt.Sprintf("MAINTENANCE_WINDOW_START=%d", p.WindowStart),
		fmt.Sprintf("MAINTENANCE_WINDOW_END=%d", p.WindowEnd),
		fmt.Sprintf("MAINTENANCE_OVERRIDE=%t", p.Override),
		fmt.Sprintf("MAINTENANCE_FENCING_PROVEN=%t", p.FencingProven),
	)
}

// runHook executes (or dry-runs) the hook and returns the report.
func (o *observer) runHook(p MaintenanceProposal, now time.Time) ExecutionReport {
	mcfg := o.cfg.maintenance()
	direction := "failover"
	if p.Kind == "failback" {
		direction = "failback"
	}
	rep := ExecutionReport{
		V: maintenanceVersion, ProposalID: p.ID(), Executor: o.cfg.Voter,
		Direction: direction, DryRun: mcfg.hookDryRun(), Epoch: p.Epoch,
		TS: now.Unix(), Nonce: randomNonce(),
	}
	args := hookArgs(mcfg, p)
	if len(args) == 0 {
		rep.Detail = "no hook_command configured; nothing executed"
		return rep
	}
	if rep.DryRun {
		rep.OK = true
		rep.Detail = "dry-run: would execute " + strings.Join(args, " ")
		return rep
	}
	ctx, cancel := context.WithTimeout(context.Background(),
		time.Duration(mcfg.HookTimeoutSeconds)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Env = hookEnv(p)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	detail := strings.TrimSpace(out.String())
	if len(detail) > 512 {
		detail = detail[len(detail)-512:]
	}
	rep.OK = err == nil
	rep.Detail = detail
	if err != nil {
		rep.Detail = strings.TrimSpace(err.Error() + " " + detail)
	}
	return rep
}

// maintenanceTick advances votes, transitions, and execution triggers.
// Only the designated executor fires the hook, exactly once per
// proposal, ahead of the window, and only while a fresh readiness
// majority (or a valid override) still holds. Otherwise: postpone.
func (o *observer) maintenanceTick(now time.Time) {
	mcfg := o.cfg.maintenance()
	if !mcfg.Enabled {
		return
	}
	o.castReadinessVotes(now)
	for _, view := range o.store.maintenanceViews(now) {
		if view.Status != "trigger_due" || view.Executor != o.cfg.Voter {
			continue
		}
		// Re-check majority at trigger time: approval alone is not
		// enough if quorum has since been lost.
		if !view.Override {
			fresh := view.FreshVotes >= o.store.rules.MinFreshVoters &&
				len(view.Domains) >= o.store.rules.MinDomains &&
				view.TotalWeight > 0 &&
				view.ReadyWeight/view.TotalWeight > o.store.rules.MajorityFraction
			if !fresh {
				o.log.Printf("maintenance %s trigger held: no fresh readiness majority (ready %g/%g, %d voters, %d domains); postponing",
					view.ID, view.ReadyWeight, view.TotalWeight, view.FreshVotes, len(view.Domains))
				continue
			}
		}
		o.store.mu.Lock()
		rec := o.store.maintRecordLocked(view.ID)
		if rec.TriggerFired {
			o.store.mu.Unlock()
			continue
		}
		rec.TriggerFired = true
		p := o.store.proposals[view.ID].Proposal
		o.store.mu.Unlock()
		o.log.Printf("maintenance %s trigger: direction=%s target=%s standby=%s dry_run=%t",
			view.ID, map[string]string{"maintenance": "failover", "failback": "failback"}[p.Kind],
			p.Target, p.PreferredStandby, mcfg.hookDryRun())
		o.hookWG.Add(1)
		go func(p MaintenanceProposal) {
			defer o.hookWG.Done()
			rep := o.runHook(p, time.Now())
			o.log.Printf("maintenance %s hook ok=%t dry_run=%t detail=%q",
				p.ID(), rep.OK, rep.DryRun, rep.Detail)
			o.store.acceptExecution(signExecution(o.key, rep), time.Now(), true)
			o.store.maintenanceViews(time.Now()) // record completion/epoch
			o.store.saveMaintenanceState()
		}(p)
	}
	o.store.saveMaintenanceState()
}

// ------------------------------------------------------------ persistence

type maintenanceState struct {
	Proposals  []SignedProposal        `json:"proposals"`
	Votes      []SignedReadinessVote   `json:"readiness_votes"`
	MemberBack []SignedMemberBack      `json:"member_back"`
	Executions []SignedExecution       `json:"executions"`
	Records    map[string]*maintRecord `json:"records"`
	Epoch      int64                   `json:"epoch"`
	Completed  int64                   `json:"completed_epoch"`
}

var saveMu sync.Mutex

func (s *store) saveMaintenanceState() {
	path := s.cfg.maintenance().StateFile
	if path == "" {
		return
	}
	saveMu.Lock()
	defer saveMu.Unlock()
	s.mu.Lock()
	st := maintenanceState{Records: s.maintRecords, Epoch: s.maintEpoch,
		Completed: s.maintCompletedEpoch}
	for _, sp := range s.proposals {
		st.Proposals = append(st.Proposals, sp)
	}
	for _, byVoter := range s.readiness {
		for _, sv := range byVoter {
			st.Votes = append(st.Votes, sv)
		}
	}
	for _, sb := range s.memberBack {
		st.MemberBack = append(st.MemberBack, sb)
	}
	for _, se := range s.executions {
		st.Executions = append(st.Executions, se)
	}
	s.mu.Unlock()
	raw, err := json.Marshal(st)
	if err != nil {
		return
	}
	tmp := filepath.Join(filepath.Dir(path), ".maintenance-state.tmp")
	if os.WriteFile(tmp, raw, 0o600) == nil {
		os.Rename(tmp, path)
	}
}

func (s *store) loadMaintenanceState() error {
	path := s.cfg.maintenance().StateFile
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var st maintenanceState
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	now := time.Now()
	// Re-verify everything through the normal accept paths. Proposals
	// first, then reports/votes/executions that reference them. Vote
	// freshness is checked against their own timestamp window by
	// accepting with now = vote time for stale-but-valid history.
	for _, sp := range st.Proposals {
		s.acceptProposal(sp, now, false)
	}
	for _, sb := range st.MemberBack {
		s.acceptMemberBack(sb, now, false)
	}
	for _, sv := range st.Votes {
		s.acceptReadinessVote(sv, time.Unix(sv.Vote.TS, 0), false)
	}
	for _, se := range st.Executions {
		s.acceptExecution(se, now, false)
	}
	s.mu.Lock()
	for id, rec := range st.Records {
		if _, ok := s.proposals[id]; ok {
			s.maintRecords[id] = rec
		}
	}
	if st.Epoch > s.maintEpoch {
		s.maintEpoch = st.Epoch
	}
	if st.Completed > s.maintCompletedEpoch {
		s.maintCompletedEpoch = st.Completed
	}
	s.mu.Unlock()
	return nil
}

// ------------------------------------------------------------ gossip sync

func (s *store) syncState() syncState {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := syncState{}
	for _, byVoter := range s.obs {
		for _, env := range byVoter {
			st.Observations = append(st.Observations, env)
		}
	}
	for _, sp := range s.proposals {
		st.Proposals = append(st.Proposals, sp)
	}
	for _, byVoter := range s.readiness {
		for _, sv := range byVoter {
			st.Votes = append(st.Votes, sv)
		}
	}
	for _, sb := range s.memberBack {
		st.MemberBack = append(st.MemberBack, sb)
	}
	for _, se := range s.executions {
		st.Executions = append(st.Executions, se)
	}
	return st
}

func (s *store) mergeSyncState(st syncState, now time.Time) {
	for _, env := range st.Observations {
		s.accept(env, now, false)
	}
	for _, sp := range st.Proposals {
		s.acceptProposal(sp, now, false)
	}
	for _, sb := range st.MemberBack {
		s.acceptMemberBack(sb, now, false)
	}
	for _, sv := range st.Votes {
		s.acceptReadinessVote(sv, now, false)
	}
	for _, se := range st.Executions {
		s.acceptExecution(se, now, false)
	}
}

// acceptGossip handles one broadcast message: wrapped gossipMsg, or a
// bare observation Envelope from an older observer.
func (s *store) acceptGossip(msg []byte, now time.Time) {
	var gm gossipMsg
	if err := json.Unmarshal(msg, &gm); err == nil &&
		(gm.Observation != nil || gm.Proposal != nil || gm.Vote != nil ||
			gm.MemberBack != nil || gm.Execution != nil) {
		switch {
		case gm.Observation != nil:
			s.accept(*gm.Observation, now, false)
		case gm.Proposal != nil:
			s.acceptProposal(*gm.Proposal, now, false)
		case gm.Vote != nil:
			s.acceptReadinessVote(*gm.Vote, now, false)
		case gm.MemberBack != nil:
			s.acceptMemberBack(*gm.MemberBack, now, false)
		case gm.Execution != nil:
			s.acceptExecution(*gm.Execution, now, false)
		}
		return
	}
	var env Envelope
	if err := json.Unmarshal(msg, &env); err == nil {
		s.accept(env, now, false)
	}
}
