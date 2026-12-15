package app

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const cacheCapacity = 256

type cacheEntry struct {
	message                *dns.Msg
	created, expires, last time.Time
}
type Cache struct {
	mu      sync.Mutex
	entries map[string]cacheEntry
}

func NewCache() *Cache { return &Cache{entries: map[string]cacheEntry{}} }
func cacheKey(q *dns.Msg) string {
	if len(q.Question) != 1 {
		return ""
	}
	opt := q.IsEdns0()
	do := false
	if opt != nil {
		if len(opt.Option) > 0 {
			return ""
		}
		do = opt.Do()
	}
	question := q.Question[0]
	return fmt.Sprintf("%s/%d/%d/%t/%t", strings.ToLower(question.Name), question.Qtype, question.Qclass, do, q.CheckingDisabled)
}
func (c *Cache) Clear()   { c.mu.Lock(); c.entries = map[string]cacheEntry{}; c.mu.Unlock() }
func (c *Cache) Len() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.entries) }
func (c *Cache) Get(query *dns.Msg) *dns.Msg {
	key := cacheKey(query)
	if key == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	now := time.Now()
	if !ok {
		return nil
	}
	if !now.Before(e.expires) {
		delete(c.entries, key)
		return nil
	}
	e.last = now
	c.entries[key] = e
	out := e.message.Copy()
	out.Id = query.Id
	out.Question = append([]dns.Question(nil), query.Question...)
	age := uint32(now.Sub(e.created) / time.Second)
	for _, section := range [][]dns.RR{out.Answer, out.Ns, out.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype != dns.TypeOPT {
				ttl := rr.Header().Ttl
				if age >= ttl {
					rr.Header().Ttl = 0
				} else {
					rr.Header().Ttl = ttl - age
				}
			}
		}
	}
	return out
}
func (c *Cache) Put(query, response *dns.Msg) {
	key := cacheKey(query)
	if key == "" || response.Rcode != dns.RcodeSuccess || response.Truncated || len(response.Answer) == 0 {
		return
	}
	raw, err := response.Pack()
	if err != nil || len(raw) > 4096 {
		return
	}
	ttl := uint32(3600)
	for _, section := range [][]dns.RR{response.Answer, response.Ns, response.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype != dns.TypeOPT {
				ttl = min(ttl, rr.Header().Ttl)
			}
		}
	}
	if ttl == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	// Concurrent misses can refresh the same key without adding a new entry.
	_, replacing := c.entries[key]
	if !replacing && len(c.entries) >= cacheCapacity {
		oldest := ""
		var at time.Time
		for k, e := range c.entries {
			if oldest == "" || e.last.Before(at) {
				oldest = k
				at = e.last
			}
		}
		delete(c.entries, oldest)
	}
	c.entries[key] = cacheEntry{response.Copy(), now, now.Add(time.Duration(ttl) * time.Second), now}
}
