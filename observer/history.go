package main

// Bounded 24-48h history ring for replay/review. Report-only: recording
// never feeds verdicts, votes, or execution. Events: observation state
// changes, verdict transitions, maintenance proposal/vote/member-back/
// execution/status transitions, gossip member join/leave, and periodic
// snapshots (all target decisions + maintenance views) so any moment in
// the window can be reconstructed. Retention and size are hard-capped;
// oldest events drop first. Optional JSONL file persists across restarts.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type HistoryConfig struct {
	Enabled         *bool  `json:"enabled,omitempty"` // default true
	RetentionHours  int    `json:"retention_hours,omitempty"`
	MaxEvents       int    `json:"max_events,omitempty"`
	MaxBytes        int64  `json:"max_bytes,omitempty"`
	SnapshotSeconds int    `json:"snapshot_seconds,omitempty"`
	File            string `json:"file,omitempty"` // JSONL ring file
}

func (c *Config) history() HistoryConfig {
	h := HistoryConfig{RetentionHours: 48, MaxEvents: 50000,
		MaxBytes: 32 << 20, SnapshotSeconds: 300}
	if c.History != nil {
		h.Enabled = c.History.Enabled
		h.File = c.History.File
		if c.History.RetentionHours > 0 {
			h.RetentionHours = c.History.RetentionHours
		}
		if c.History.MaxEvents > 0 {
			h.MaxEvents = c.History.MaxEvents
		}
		if c.History.MaxBytes > 0 {
			h.MaxBytes = c.History.MaxBytes
		}
		if c.History.SnapshotSeconds > 0 {
			h.SnapshotSeconds = c.History.SnapshotSeconds
		}
	}
	if h.RetentionHours > 48 {
		h.RetentionHours = 48
	}
	return h
}

func (h HistoryConfig) enabled() bool { return h.Enabled == nil || *h.Enabled }

type HistoryEvent struct {
	Seq    int64           `json:"seq"`
	TS     int64           `json:"ts"` // unix seconds, observer clock
	Node   string          `json:"node"`
	Type   string          `json:"type"` // observation|verdict|proposal|readiness_vote|member_back|execution|maintenance_status|member|snapshot
	Target string          `json:"target,omitempty"`
	Voter  string          `json:"voter,omitempty"`
	State  string          `json:"state,omitempty"`
	Detail string          `json:"detail,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
}

type historyRing struct {
	mu     sync.Mutex
	cfg    HistoryConfig
	node   string
	events []HistoryEvent
	bytes  int64
	seq    int64
	dirty  int // events since last file rewrite
}

func newHistoryRing(cfg *Config) *historyRing {
	h := &historyRing{cfg: cfg.history(), node: cfg.Voter}
	h.load()
	return h
}

func eventBytes(e HistoryEvent) int64 {
	n := int64(160 + len(e.Type) + len(e.Target) + len(e.Voter) + len(e.Detail))
	return n + int64(len(e.Data))
}

func (h *historyRing) load() {
	if h.cfg.File == "" || !h.cfg.enabled() {
		return
	}
	f, err := os.Open(h.cfg.File)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	cutoff := time.Now().Add(-time.Duration(h.cfg.RetentionHours) * time.Hour).Unix()
	for sc.Scan() {
		var e HistoryEvent
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.TS >= cutoff {
			h.events = append(h.events, e)
			h.bytes += eventBytes(e)
			if e.Seq > h.seq {
				h.seq = e.Seq
			}
		}
	}
	h.pruneLocked(time.Now())
}

func (h *historyRing) pruneLocked(now time.Time) {
	cutoff := now.Add(-time.Duration(h.cfg.RetentionHours) * time.Hour).Unix()
	kept := h.events[:0]
	for _, e := range h.events {
		if e.TS < cutoff {
			h.bytes -= eventBytes(e)
		} else {
			kept = append(kept, e)
		}
	}
	h.events = kept
	i := 0
	for len(h.events)-i > h.cfg.MaxEvents || (h.bytes > h.cfg.MaxBytes && len(h.events)-i > 1) {
		h.bytes -= eventBytes(h.events[i])
		i++
	}
	if i > 0 {
		h.events = append([]HistoryEvent(nil), h.events[i:]...)
	}
	if h.bytes < 0 {
		h.bytes = 0
	}
}

// record appends one event; never blocks verdict paths on disk for long:
// file rewrite is batched (every 50 events or on flush).
func (h *historyRing) record(e HistoryEvent) {
	if h == nil || !h.cfg.enabled() {
		return
	}
	h.mu.Lock()
	h.seq++
	e.Seq, e.Node = h.seq, h.node
	if e.TS == 0 {
		e.TS = time.Now().Unix()
	}
	h.events = append(h.events, e)
	h.bytes += eventBytes(e)
	h.pruneLocked(time.Unix(e.TS, 0))
	h.dirty++
	flush := h.dirty >= 50
	if flush {
		h.dirty = 0
	}
	h.mu.Unlock()
	if flush {
		h.flush()
	}
}

func (h *historyRing) flush() {
	if h == nil || h.cfg.File == "" || !h.cfg.enabled() {
		return
	}
	h.mu.Lock()
	events := append([]HistoryEvent(nil), h.events...)
	h.dirty = 0
	h.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(h.cfg.File), 0o700); err != nil {
		return
	}
	tmp := h.cfg.File + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return
	}
	w := bufio.NewWriter(f)
	for _, e := range events {
		raw, _ := json.Marshal(e)
		w.Write(raw)
		w.WriteByte('\n')
	}
	if w.Flush() == nil && f.Close() == nil {
		os.Rename(tmp, h.cfg.File)
	} else {
		f.Close()
	}
}

type historyQuery struct {
	From, To int64
	Target   string
	Type     string
	Limit    int
}

func (h *historyRing) query(q historyQuery) []HistoryEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pruneLocked(time.Now())
	var out []HistoryEvent
	for _, e := range h.events {
		if q.From > 0 && e.TS < q.From {
			continue
		}
		if q.To > 0 && e.TS > q.To {
			continue
		}
		if q.Target != "" && e.Target != q.Target {
			continue
		}
		if q.Type != "" && e.Type != q.Type {
			continue
		}
		out = append(out, e)
	}
	if q.Limit > 0 && len(out) > q.Limit {
		out = out[len(out)-q.Limit:]
	}
	if out == nil {
		out = []HistoryEvent{}
	}
	return out
}

func (h *historyRing) stats() map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pruneLocked(time.Now())
	var oldest, newest int64
	if len(h.events) > 0 {
		oldest, newest = h.events[0].TS, h.events[len(h.events)-1].TS
	}
	return map[string]any{"enabled": h.cfg.enabled(), "node": h.node,
		"events": len(h.events), "bytes": h.bytes,
		"retention_hours": h.cfg.RetentionHours, "max_events": h.cfg.MaxEvents,
		"max_bytes": h.cfg.MaxBytes, "snapshot_seconds": h.cfg.SnapshotSeconds,
		"oldest_ts": oldest, "newest_ts": newest, "file": h.cfg.File}
}

// replayAt returns the newest snapshot at/before at plus events in
// (snapshot_ts, at], so the state at that moment can be reviewed.
func (h *historyRing) replayAt(at int64) map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	var snap *HistoryEvent
	var after []HistoryEvent
	for i := range h.events {
		e := h.events[i]
		if e.TS > at {
			break
		}
		if e.Type == "snapshot" {
			ev := e
			snap = &ev
			after = nil
		} else if snap != nil {
			after = append(after, e)
		}
	}
	if after == nil {
		after = []HistoryEvent{}
	}
	out := map[string]any{"at": at, "events_after_snapshot": after}
	if snap != nil {
		out["snapshot"] = snap
	} else {
		out["snapshot"] = nil
		// No snapshot yet: return all events up to at (bounded).
		var all []HistoryEvent
		for _, e := range h.events {
			if e.TS <= at {
				all = append(all, e)
			}
		}
		if len(all) > 1000 {
			all = all[len(all)-1000:]
		}
		out["events_after_snapshot"] = all
	}
	return out
}

// ------------------------------------------------------------ recording

func (s *store) recordObservation(env Envelope, prevState string) {
	if s.history == nil || env.Payload.State == prevState {
		return
	}
	s.history.record(HistoryEvent{TS: int64(env.Payload.TS), Type: "observation",
		Target: env.Payload.Target, Voter: env.Payload.Voter,
		State: env.Payload.State, Detail: env.Payload.Detail})
}

func (o *observer) snapshotHistory(now time.Time) {
	if o.store.history == nil {
		return
	}
	st := o.status()
	raw, _ := json.Marshal(map[string]any{
		"targets": st.Targets, "maintenance": st.Maintenance,
		"members": st.Members, "epoch": st.Epoch,
		"maintenance_epoch": st.MaintenanceEpoch,
		"accepted":          st.Accepted, "rejected": st.Rejected})
	o.store.history.record(HistoryEvent{TS: now.Unix(), Type: "snapshot", Data: raw})
	o.store.history.flush()
}

// ------------------------------------------------------------ HTTP / UI

func parseHistoryQuery(r *http.Request) historyQuery {
	q := historyQuery{Target: r.URL.Query().Get("target"),
		Type: r.URL.Query().Get("type"), Limit: 1000}
	if v, err := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64); err == nil {
		q.From = v
	}
	if v, err := strconv.ParseInt(r.URL.Query().Get("to"), 10, 64); err == nil {
		q.To = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
		q.Limit = v
		if q.Limit > 10000 {
			q.Limit = 10000
		}
	}
	if hrs, err := strconv.Atoi(r.URL.Query().Get("hours")); err == nil && hrs > 0 && q.From == 0 {
		q.From = time.Now().Add(-time.Duration(hrs) * time.Hour).Unix()
	}
	return q
}

// renderHistory: chart/table-first timeline scrubber. First viewport is
// counts + hourly bars + scrubber; event rows below. No paragraphs.
func renderHistory(stats map[string]any, events []HistoryEvent) string {
	esc := html.EscapeString
	byType := map[string]int{}
	byHour := map[int64]int{}
	var minTS, maxTS int64
	for _, e := range events {
		byType[e.Type]++
		byHour[e.TS/3600]++
		if minTS == 0 || e.TS < minTS {
			minTS = e.TS
		}
		if e.TS > maxTS {
			maxTS = e.TS
		}
	}
	hours := make([]int64, 0, len(byHour))
	maxHour := 1
	for h, n := range byHour {
		hours = append(hours, h)
		if n > maxHour {
			maxHour = n
		}
	}
	sort.Slice(hours, func(i, j int) bool { return hours[i] < hours[j] })
	types := make([]string, 0, len(byType))
	for t := range byType {
		types = append(types, t)
	}
	sort.Strings(types)
	var b strings.Builder
	b.WriteString("<!doctype html><html lang='en'><head><meta charset='utf-8'>" +
		"<meta name='viewport' content='width=device-width,initial-scale=1'>" +
		"<title>Quorum History</title><style>" +
		":root{color-scheme:dark;--bg:#0b1020;--card:#141b31;--line:#263154;--tx:#e8ecf8;--mut:#93a0c2;--up:#2fbf71;--down:#e5484d;--acc:#5b8cff}" +
		"*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:14px/1.45 system-ui,sans-serif}" +
		"main{max-width:1180px;margin:0 auto;padding:18px 16px 32px}h1{font-size:22px;margin:0}" +
		".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:14px 0}" +
		".kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px}" +
		".kpi b{display:block;font-size:24px}.kpi span{color:var(--mut);font-size:12px}" +
		".card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px;margin-bottom:12px}" +
		".bars{display:flex;align-items:flex-end;gap:2px;height:90px}.bars i{flex:1;background:var(--acc);min-height:2px;border-radius:2px 2px 0 0}" +
		"table{width:100%;border-collapse:collapse;font-size:13px}th{color:var(--mut);text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}" +
		"td{padding:5px 8px;border-bottom:1px solid #1c2547}.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}" +
		"input[type=range]{width:100%}a{color:var(--acc)}pre{overflow:auto;font-size:12px;max-height:420px}" +
		".pill{display:inline-block;padding:1px 8px;border-radius:99px;font-size:11px;background:#2a3352}" +
		"</style></head><body><main>")
	fmt.Fprintf(&b, "<h1>Quorum History &mdash; %s</h1>", esc(fmt.Sprint(stats["node"])))
	fmt.Fprintf(&b, "<section class='kpis'>"+
		"<div class='kpi'><b>%v</b><span>events retained</span></div>"+
		"<div class='kpi'><b>%vh</b><span>retention</span></div>"+
		"<div class='kpi'><b>%.1f MB</b><span>ring size / %v cap</span></div>"+
		"<div class='kpi'><b>%d</b><span>events shown</span></div></section>",
		stats["events"], stats["retention_hours"],
		float64(stats["bytes"].(int64))/(1<<20), stats["max_bytes"], len(events))
	b.WriteString("<section class='card'><div class='bars'>")
	for _, h := range hours {
		fmt.Fprintf(&b, "<i style='height:%d%%' title='%s UTC: %d events'></i>",
			100*byHour[h]/maxHour, time.Unix(h*3600, 0).UTC().Format("01-02 15:00"), byHour[h])
	}
	b.WriteString("</div><table><tr><th>Type</th><th class='num'>Count</th></tr>")
	for _, t := range types {
		fmt.Fprintf(&b, "<tr><td>%s</td><td class='num'>%d</td></tr>", esc(t), byType[t])
	}
	b.WriteString("</table></section>")
	if minTS > 0 {
		fmt.Fprintf(&b, "<section class='card'><input type='range' id='scrub' min='%d' max='%d' value='%d'>"+
			"<div><span id='when'></span> &middot; <a id='replay' href='#'>replay JSON</a></div>"+
			"<pre id='out'></pre></section>", minTS, maxTS, maxTS)
		b.WriteString("<script>var s=document.getElementById('scrub');" +
			"function show(){var at=+s.value,d=new Date(at*1000);" +
			"document.getElementById('when').textContent=d.toLocaleString();" +
			"document.getElementById('replay').href='/history/replay?at='+at;" +
			"fetch('/history/replay?at='+at).then(function(r){return r.json()}).then(function(j){" +
			"var snap=j.snapshot,lines=[];" +
			"if(snap&&snap.data&&snap.data.targets){Object.keys(snap.data.targets).sort().forEach(function(k){" +
			"var t=snap.data.targets[k];lines.push(k+': '+t.verdict+' up '+t.up_weight+'/down '+t.down_weight);});}" +
			"lines.push('');(j.events_after_snapshot||[]).forEach(function(e){" +
			"lines.push(new Date(e.ts*1000).toLocaleTimeString()+' '+e.type+' '+(e.target||'')+' '+(e.voter||'')+' '+(e.state||'')+' '+(e.detail||''));});" +
			"document.getElementById('out').textContent=lines.join('\\n')||'no snapshot';});}" +
			"s.oninput=show;show();</script>")
	}
	b.WriteString(eventHistorySection(events))
	b.WriteString("</main></body></html>")
	return b.String()
}

func (o *observer) historyHandlers(mux *http.ServeMux, writeJSON func(http.ResponseWriter, int, any)) {
	mux.HandleFunc("/history", func(w http.ResponseWriter, r *http.Request) {
		events := o.store.history.query(parseHistoryQuery(r))
		if r.URL.Query().Get("format") == "json" {
			writeJSON(w, 200, map[string]any{"stats": o.store.history.stats(), "events": events})
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, renderHistory(o.store.history.stats(), events))
	})
	mux.HandleFunc("/history/events", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"stats": o.store.history.stats(),
			"events": o.store.history.query(parseHistoryQuery(r))})
	})
	mux.HandleFunc("/history/replay", func(w http.ResponseWriter, r *http.Request) {
		at := time.Now().Unix()
		if v, err := strconv.ParseInt(r.URL.Query().Get("at"), 10, 64); err == nil {
			at = v
		}
		writeJSON(w, 200, o.store.history.replayAt(at))
	})
}

// historyCLI: observer history --url <base> [--hours 48] [--target x]
// [--type verdict] [--at unix]
func historyCLI(args []string) int {
	urlBase, target, typ := "", "", ""
	hours, at := 48, int64(0)
	for i := 0; i < len(args); i++ {
		next := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch args[i] {
		case "--url":
			urlBase = next()
		case "--target":
			target = next()
		case "--type":
			typ = next()
		case "--hours":
			hours, _ = strconv.Atoi(next())
		case "--at":
			at, _ = strconv.ParseInt(next(), 10, 64)
		}
	}
	if urlBase == "" {
		fmt.Fprintln(os.Stderr, "need --url")
		return 2
	}
	u := strings.TrimRight(urlBase, "/")
	if at > 0 {
		u += fmt.Sprintf("/history/replay?at=%d", at)
	} else {
		u += fmt.Sprintf("/history/events?hours=%d&limit=10000", hours)
		if target != "" {
			u += "&target=" + target
		}
		if typ != "" {
			u += "&type=" + typ
		}
	}
	resp, err := http.Get(u) //nolint:gosec // operator-supplied observer URL
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer resp.Body.Close()
	var raw json.RawMessage
	if json.NewDecoder(resp.Body).Decode(&raw) != nil {
		return 1
	}
	var pretty bytes.Buffer
	json.Indent(&pretty, raw, "", "  ")
	fmt.Println(pretty.String())
	if resp.StatusCode != 200 {
		return 1
	}
	return 0
}

// eventHistorySection: bottom-of-page browsable event history (failovers,
// re-votes/verdicts, fail-backs, suspected outages, proposals, member
// join/leave, snapshots) with search, type/target filters, pagination.
// Table-first, no paragraphs. Snapshot payloads stripped for page size.
func eventHistorySection(events []HistoryEvent) string {
	stripped := make([]HistoryEvent, len(events))
	for i, e := range events {
		e.Data = nil
		stripped[i] = e
	}
	raw, _ := json.Marshal(stripped)
	var b strings.Builder
	b.WriteString("<section class='card' id='event-history'><h2>Event history &mdash; 48h</h2>" +
		"<div class='eh-controls'>" +
		"<input id='eh-q' type='search' placeholder='Search events' aria-label='Search events'>" +
		"<select id='eh-type' aria-label='Event type'><option value=''>all types</option></select>" +
		"<select id='eh-target' aria-label='Target'><option value=''>all targets</option></select>" +
		"<select id='eh-size' aria-label='Page size'><option>25</option><option selected>50</option><option>100</option><option>250</option></select>" +
		"<button id='eh-prev' type='button'>&larr; newer</button>" +
		"<span id='eh-page'></span>" +
		"<button id='eh-next' type='button'>older &rarr;</button>" +
		"<a href='/history'>replay</a></div>" +
		"<div class='eh-scroll'><table><thead><tr><th>Time</th><th>Event</th><th>Target</th><th>Voter</th><th>State</th><th>Detail</th></tr></thead>" +
		"<tbody id='eh-body'></tbody></table></div></section>" +
		"<style>.eh-controls{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px}" +
		".eh-controls input,.eh-controls select,.eh-controls button{background:#0e1530;color:var(--tx,#e8ecf8);border:1px solid var(--line,#263154);border-radius:8px;padding:6px}" +
		".eh-scroll{max-height:560px;overflow:auto}.eh-scroll thead th{position:sticky;top:0;background:var(--card,#141b31)}" +
		".eh-down{color:#ff8a8e}.eh-up{color:#5eeaa0}</style>")
	fmt.Fprintf(&b, "<script>var EH=%s;", strings.ReplaceAll(string(raw), "</", "<\\/"))
	b.WriteString("EH.sort(function(a,b){return b.ts-a.ts||b.seq-a.seq});" +
		"var labels={verdict:'re-vote / verdict',execution:'failover / failback execution',member_back:'failback request',proposal:'maintenance proposal',readiness_vote:'readiness vote',maintenance_status:'maintenance status',observation:'observation',member:'member join/leave',snapshot:'snapshot'};" +
		"function fill(id,key){var s=document.getElementById(id),seen={};EH.forEach(function(e){if(e[key])seen[e[key]]=1});" +
		"Object.keys(seen).sort().forEach(function(v){var o=document.createElement('option');o.value=v;o.textContent=(labels[v]||v);s.appendChild(o)});}" +
		"fill('eh-type','type');fill('eh-target','target');" +
		"var page=0,dirty=false;" +
		"function esc(s){return String(s||'').replace(/[&<>\"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]})}" +
		"function filtered(){var q=document.getElementById('eh-q').value.toLowerCase()," +
		"t=document.getElementById('eh-type').value,g=document.getElementById('eh-target').value;" +
		"return EH.filter(function(e){if(t&&e.type!==t)return false;if(g&&e.target!==g)return false;" +
		"if(!q)return true;return (e.type+' '+(labels[e.type]||'')+' '+(e.target||'')+' '+(e.voter||'')+' '+(e.state||'')+' '+(e.detail||'')).toLowerCase().indexOf(q)>=0;});}" +
		"function draw(){var rows=filtered(),size=+document.getElementById('eh-size').value," +
		"pages=Math.max(1,Math.ceil(rows.length/size));if(page>=pages)page=pages-1;if(page<0)page=0;" +
		"var html='';rows.slice(page*size,(page+1)*size).forEach(function(e){" +
		"var cls=e.state==='down'?'eh-down':(e.state==='up'?'eh-up':'');" +
		"var suspected=(e.type==='observation'&&e.state==='down')?'suspected outage':(labels[e.type]||e.type);" +
		"html+='<tr><td class=\"num\">'+esc(new Date(e.ts*1000).toLocaleString())+'</td><td><span class=\"pill\">'+esc(suspected)+'</span></td><td>'+esc(e.target)+'</td><td>'+esc(e.voter)+'</td><td class=\"'+cls+'\">'+esc(e.state)+'</td><td>'+esc(e.detail)+'</td></tr>';});" +
		"document.getElementById('eh-body').innerHTML=html||'<tr><td colspan=\"6\">no events</td></tr>';" +
		"document.getElementById('eh-page').textContent=rows.length+' events \\u00b7 page '+(page+1)+'/'+pages;" +
		"document.getElementById('eh-prev').disabled=page===0;document.getElementById('eh-next').disabled=page>=pages-1;}" +
		"['eh-q','eh-type','eh-target','eh-size'].forEach(function(id){document.getElementById(id).addEventListener('input',function(){dirty=true;page=0;draw()})});" +
		"document.getElementById('eh-prev').onclick=function(){dirty=true;page--;draw()};" +
		"document.getElementById('eh-next').onclick=function(){dirty=true;page++;draw()};" +
		"draw();window.__ehDirty=function(){return dirty};})();</script>")
	// fix: wrap script body in IIFE opening
	s := b.String()
	s = strings.Replace(s, "<script>var EH=", "<script>(function(){var EH=", 1)
	return s
}
