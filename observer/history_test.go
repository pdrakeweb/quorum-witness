package main

import (
	"os"
	"path/filepath"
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
