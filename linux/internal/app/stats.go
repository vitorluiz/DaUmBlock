package app

import (
	"encoding/json"
	"os"
	"slices"
	"sync"
	"time"
)

const logCapacity = 512

type Entry struct {
	TS     int64  `json:"ts"`
	Domain string `json:"domain"`
	Client string `json:"client"`
	QType  uint16 `json:"qtype"`
	Status int    `json:"status"`
	Lat    int64  `json:"lat"`
}
type Day struct {
	DoH     uint64 `json:"doh"`
	Queries uint64 `json:"q"`
	Blocked uint64 `json:"b"`
	Cached  uint64 `json:"c"`
	Latency uint64 `json:"latency"`
}
type statSnapshot struct {
	Entries []Entry       `json:"entries"`
	Days    map[int64]Day `json:"days"`
	Hours   map[int64]Day `json:"hours"`
}
type Statistics struct {
	mu          sync.Mutex
	ring        [logCapacity]Entry
	head, count int
	days        map[int64]Day
	hours       map[int64]Day
}

func NewStatistics() *Statistics { return &Statistics{days: map[int64]Day{}, hours: map[int64]Day{}} }
func (s *Statistics) Record(domain, client string, qtype uint16, status int, elapsed time.Duration, doh bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	e := Entry{now.Unix(), domain, client, qtype, status, elapsed.Milliseconds()}
	s.ring[s.head] = e
	s.head = (s.head + 1) % logCapacity
	if s.count < logCapacity {
		s.count++
	}
	for _, item := range []struct {
		table map[int64]Day
		key   int64
	}{{s.days, now.Unix() / 86400}, {s.hours, now.Unix() / 3600}} {
		d := item.table[item.key]
		d.Queries++
		if doh {
			d.DoH++
		}
		if blocked(status) {
			d.Blocked++
		}
		if status == 5 {
			d.Cached++
		}
		d.Latency += uint64(max(0, elapsed.Microseconds()))
		item.table[item.key] = d
	}
	for k := range s.days {
		if k < now.Unix()/86400-89 {
			delete(s.days, k)
		}
	}
	for k := range s.hours {
		if k < now.Unix()/3600-23 {
			delete(s.hours, k)
		}
	}
}
func (s *Statistics) snapshotLocked() statSnapshot {
	out := statSnapshot{Entries: []Entry{}, Days: map[int64]Day{}, Hours: map[int64]Day{}}
	for i := 0; i < s.count; i++ {
		e := s.ring[(s.head-1-i+logCapacity)%logCapacity]
		if e.TS > 0 {
			out.Entries = append(out.Entries, e)
		}
	}
	for k, v := range s.days {
		out.Days[k] = v
	}
	for k, v := range s.hours {
		out.Hours[k] = v
	}
	return out
}
func (s *Statistics) Snapshot() statSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotLocked()
}
func (s *Statistics) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ring = [logCapacity]Entry{}
	s.head = 0
	s.count = 0
	s.days = map[int64]Day{}
	s.hours = map[int64]Day{}
}
func (s *Statistics) Prune(days int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := time.Now().Add(-time.Duration(days) * 24 * time.Hour).Unix()
	for i, e := range s.ring {
		if e.TS < cut {
			s.ring[i] = Entry{}
		}
	}
	for k := range s.days {
		if k < cut/86400 {
			delete(s.days, k)
		}
	}
}
func (s *Statistics) Load(path string, days int) {
	if info, err := os.Stat(path); err != nil || info.Size() > 512<<10 {
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 512<<10 {
		return
	}
	var snap statSnapshot
	if json.Unmarshal(raw, &snap) != nil || len(snap.Entries) > logCapacity || len(snap.Days) > 90 || len(snap.Hours) > 24 {
		return
	}
	for i := len(snap.Entries) - 1; i >= 0; i-- {
		e := snap.Entries[i]
		if len(e.Domain) > 253 || len(e.Client) > 64 {
			continue
		}
		s.ring[s.head] = e
		s.head = (s.head + 1) % logCapacity
		s.count++
	}
	if snap.Days != nil {
		s.days = snap.Days
	}
	if snap.Hours != nil {
		s.hours = snap.Hours
	}
	s.Prune(days)
}
func (s *Statistics) Save(path string) error { return atomicJSON(path, s.Snapshot()) }

type rank struct {
	Name  string `json:"name"`
	Count uint64 `json:"count"`
}

func ranks(table map[string]uint64) []rank {
	out := make([]rank, 0, len(table))
	for name, count := range table {
		out = append(out, rank{name, count})
	}
	slices.SortFunc(out, func(a, b rank) int {
		if a.Count > b.Count {
			return -1
		}
		if a.Count < b.Count {
			return 1
		}
		return 0
	})
	return out[:min(10, len(out))]
}

func (s *Statistics) Dashboard(c Config) map[string]any {
	snap := s.Snapshot()
	var totals Day
	for _, d := range snap.Days {
		totals.Queries += d.Queries
		totals.DoH += d.DoH
		totals.Blocked += d.Blocked
		totals.Cached += d.Cached
		totals.Latency += d.Latency
	}
	allowHours := make([]uint64, 24)
	blockHours := make([]uint64, 24)
	nowHour := time.Now().Unix() / 3600
	for i := 0; i < 24; i++ {
		d := snap.Hours[nowHour-23+int64(i)]
		allowHours[i] = d.Queries - d.Blocked
		blockHours[i] = d.Blocked
	}
	keys := make([]int64, 0, len(snap.Days))
	for day := range snap.Days {
		keys = append(keys, day)
	}
	slices.Sort(keys)
	daily := make([]map[string]any, 0, len(keys))
	for _, key := range keys {
		d := snap.Days[key]
		daily = append(daily, map[string]any{"d": key, "a": d.Queries - d.Blocked, "b": d.Blocked})
	}
	queried := map[string]uint64{}
	denied := map[string]uint64{}
	clients := map[string]map[string]any{}
	for _, e := range snap.Entries {
		queried[e.Domain]++
		if blocked(e.Status) {
			denied[e.Domain]++
		}
		item := clients[e.Client]
		if item == nil {
			custom := c.Clients[e.Client]
			name := custom.Name
			if name == "" {
				name = e.Client
			}
			item = map[string]any{"ip": e.Client, "name": name, "icon": custom.Icon, "count": uint64(0), "blocked": uint64(0)}
			clients[e.Client] = item
		}
		item["count"] = item["count"].(uint64) + 1
		if blocked(e.Status) {
			item["blocked"] = item["blocked"].(uint64) + 1
		}
	}
	clientList := make([]map[string]any, 0, len(clients))
	for _, client := range clients {
		clientList = append(clientList, client)
	}
	slices.SortFunc(clientList, func(a, b map[string]any) int {
		if a["count"].(uint64) > b["count"].(uint64) {
			return -1
		}
		if a["count"].(uint64) < b["count"].(uint64) {
			return 1
		}
		return 0
	})
	denom := float64(max(uint64(1), totals.Queries))
	// Both counters are accumulated over the same retained daily buckets.
	return map[string]any{"dohServed": totals.DoH, "totalQueries": totals.Queries, "blockedQueries": totals.Blocked, "blockedPct": float64(totals.Blocked) * 100 / denom, "cacheHitPct": float64(totals.Cached) * 100 / denom, "avgLatencyMs": float64(totals.Latency) / 1000 / denom, "hourlyAllowed": allowHours, "hourlyBlocked": blockHours, "dailyHistory": daily, "topBlocked": ranks(denied), "topQueried": ranks(queried), "topClients": clientList, "retentionDays": c.Retention}
}
