package app

import (
	"fmt"
	"net"
	"testing"

	"github.com/miekg/dns"
)

func dnsCacheTestReply(query *dns.Msg, address string) *dns.Msg {
	response := new(dns.Msg)
	response.SetReply(query)
	response.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600},
		A:   net.ParseIP(address),
	}}
	return response
}

func populateDNSCache(t *testing.T) (*Cache, []*dns.Msg) {
	t.Helper()
	cache := NewCache()
	queries := make([]*dns.Msg, cacheCapacity)
	for i := range queries {
		query := new(dns.Msg)
		query.SetQuestion(fmt.Sprintf("entry-%d.example.", i), dns.TypeA)
		cache.Put(query, dnsCacheTestReply(query, "203.0.113.1"))
		queries[i] = query
	}
	if cache.Len() != cacheCapacity {
		t.Fatal("fixture did not fill the cache")
	}
	return cache, queries
}

func TestCacheRefreshAtCapacityPreservesOtherEntries(t *testing.T) {
	cache, queries := populateDNSCache(t)
	latest := queries[len(queries)-1]
	cache.Put(latest, dnsCacheTestReply(latest, "203.0.113.2"))
	if cache.Len() != cacheCapacity {
		t.Fatal("refreshing an existing response evicted another cached domain")
	}
	for _, query := range queries {
		if cache.Get(query) == nil {
			t.Fatalf("refresh removed unrelated response %s", query.Question[0].Name)
		}
	}
	updated := cache.Get(latest)
	if !updated.Answer[0].(*dns.A).A.Equal(net.ParseIP("203.0.113.2")) {
		t.Fatal("existing response was not refreshed")
	}
}

func TestCacheEvictsOldestForNewEntryAtCapacity(t *testing.T) {
	cache, queries := populateDNSCache(t)
	query := new(dns.Msg)
	query.SetQuestion("new-entry.example.", dns.TypeA)
	cache.Put(query, dnsCacheTestReply(query, "203.0.113.2"))
	if cache.Len() != cacheCapacity {
		t.Fatal("new entry exceeded the cache bound")
	}
	if cache.Get(queries[0]) != nil {
		t.Fatal("oldest entry was not evicted")
	}
	if cache.Get(query) == nil {
		t.Fatal("new entry was not cached")
	}
}
