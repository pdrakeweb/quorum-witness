package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func histCfg(dir string) *Config {
	return &Config{Voter: "node-a", History: &HistoryConfig{
		RetentionHours: 48, MaxEvents: 5, MaxBytes: 1 << 20,
		SnapshotSeconds: 300, File: filepath.Join(dir, "history.jsonl")}}
}

func TestHistoryRingCapsAndRetention(t *testing.T) {
	h := newHistoryRing(histCfg(t.TempDir()))
	now := time.Now().Unix()
	for i := 0; i < 8; i++ {
		h.record(HistoryEvent{TS: now + int64(i), Type: "verdict", Target: "t"})
	}
	if got := len(h.query(historyQuery{})); got != 5 {
		t.Fatalf("max_events cap: got %d want 5", got)
	}
	h.record(HistoryEvent{TS: now - 49*3600, Type: "verdict", Target: "old"})
	for _, e := range h.query(historyQuery{}) {
		if e.Target == "old" {
			t.Fatal("event older than retention retained")
		}
	}
}

func TestHistoryPersistenceAndReplay(t *testing.T) {
	dir := t.TempDir()
	cfg := histCfg(dir)
	cfg.History.MaxEvents = 100
	h := newHistoryRing(cfg)
	base := time.Now().Add(-time.Hour).Unix()
	h.record(HistoryEvent{TS: base, Type: "snapshot", Data: []byte(`{"targets":{}}`)})
	h.record(HistoryEvent{TS: base + 60, Type: "verdict", Target: "app-host", State: "hold_no_quorum"})
	h.record(HistoryEvent{TS: base + 120, Type: "observation", Target: "app-host", Voter: "observer-a", State: "down"})
	h.flush()
	if st, err := os.Stat(cfg.History.File); err != nil || st.Size() == 0 {
		t.Fatalf("history file: %v", err)
	}
	h2 := newHistoryRing(cfg)
	if got := len(h2.query(historyQuery{Target: "app-host"})); got != 2 {
		t.Fatalf("reloaded target events: got %d want 2", got)
	}
	rep := h2.replayAt(base + 90)
	after := rep["events_after_snapshot"].([]HistoryEvent)
	if rep["snapshot"] == nil || len(after) != 1 || after[0].Type != "verdict" {
		t.Fatalf("replay: %+v", rep)
	}
}

func TestHistoryDisabled(t *testing.T) {
	off := false
	h := newHistoryRing(&Config{Voter: "n", History: &HistoryConfig{Enabled: &off}})
	h.record(HistoryEvent{Type: "verdict"})
	if len(h.query(historyQuery{})) != 0 {
		t.Fatal("disabled history recorded")
	}
}

func TestEventHistorySection(t *testing.T) {
	events := []HistoryEvent{
		{Seq: 1, TS: 1000, Type: "observation", Target: "prometheus", Voter: "failover1", State: "down", Detail: "timeout"},
		{Seq: 2, TS: 2000, Type: "verdict", Target: "prometheus", State: "majority_down_sustained"},
		{Seq: 3, TS: 3000, Type: "execution", Target: "docker-vm", State: "completed", Detail: "failback"},
		{Seq: 4, TS: 4000, Type: "snapshot", Data: []byte(`{"secret":"x"}`)},
	}
	html := eventHistorySection(events)
	for _, want := range []string{"Event history", "eh-q", "eh-type", "eh-target", "eh-prev", "eh-next", "suspected outage", "re-vote / verdict", "prometheus"} {
		if !strings.Contains(html, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if strings.Contains(html, "secret") {
		t.Fatal("snapshot payload leaked into page")
	}
	dash := renderDashboardEvents(Status{Node: "srv-a", VoteTTLSeconds: 90}, events)
	if !strings.Contains(dash, "id='event-history'") {
		t.Fatal("dashboard missing bottom event history")
	}
	if strings.Index(dash, "Gossip members") > strings.Index(dash, "event-history") {
		t.Fatal("event history not at bottom")
	}
}
