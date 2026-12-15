package app

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDoHValidatesTLSAndDNSResponse(t *testing.T) {
	tamper := false
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/dns-message" {
			t.Error("invalid DoH request")
		}
		raw, _ := io.ReadAll(r.Body)
		query := new(dns.Msg)
		if err := query.Unpack(raw); err != nil {
			t.Error(err)
			return
		}
		answer := new(dns.Msg)
		answer.SetReply(query)
		if tamper {
			answer.Question[0].Name = "different.example."
		}
		answer.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: 1, Ttl: 60}, A: net.ParseIP("203.0.113.9")}}
		body, _ := answer.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(body)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	c := DefaultConfig()
	c.DoH1 = "https://example.com/dns-query"
	c.DoH2 = ""
	client := server.Client()
	transport := client.Transport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	client.Transport = transport
	n := &NetworkUpstream{bootstrap: c.Upstream1, client: client}
	query := new(dns.Msg)
	query.SetQuestion("allowed.example.", dns.TypeA)
	answer, err := n.Exchange(context.Background(), query, c)
	if err != nil || answer.Id != query.Id || len(answer.Answer) != 1 {
		t.Fatalf("verified DoH failed: %v", err)
	}
	tamper = true
	if _, err = n.Exchange(context.Background(), query, c); err == nil {
		t.Fatal("mismatched DNS question accepted")
	}
	untrusted := transport.Clone()
	untrusted.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	n.client = &http.Client{Transport: untrusted, Timeout: time.Second}
	if _, err = n.Exchange(context.Background(), query, c); err == nil {
		t.Fatal("untrusted TLS certificate accepted")
	}
}

func TestStatsBoundsAndRetention(t *testing.T) {
	s := NewStatistics()
	for i := 0; i < logCapacity+100; i++ {
		s.Record("ads.example", "10.0.0.1", dns.TypeA, 2, time.Millisecond, false)
	}
	snap := s.Snapshot()
	if len(snap.Entries) != logCapacity {
		t.Fatalf("log grew to %d", len(snap.Entries))
	}
	if got := s.Dashboard(DefaultConfig())["totalQueries"]; got != uint64(logCapacity+100) {
		t.Fatal("aggregate count was truncated with the log")
	}
	s.mu.Lock()
	s.ring[0].TS = time.Now().Add(-10 * 24 * time.Hour).Unix()
	s.mu.Unlock()
	s.Prune(7)
	for _, entry := range s.Snapshot().Entries {
		if entry.TS < time.Now().Add(-7*24*time.Hour).Unix() {
			t.Fatal("expired query retained")
		}
	}
}

func TestAccountChangeInvalidatesOldSessions(t *testing.T) {
	a, ctx := newTestApp(t)
	handler, cookie := setup(t, a, ctx)
	oldHash := a.Config().Password
	w := apiRequest(handler, "POST", "/api/settings/account", mapValues("user", "admin", "pass", "a-new-test-password"), cookie, true)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if w = apiRequest(handler, "GET", "/api/dashboard", nil, cookie, false); w.Code != 401 {
		t.Fatal("old account session remained valid")
	}
	if err := a.newSession(httptest.NewRecorder(), httptest.NewRequest("POST", "http://localhost/api/login", nil), oldHash); err == nil {
		t.Fatal("in-flight old-password login created a fresh session")
	}
}

func mapValues(pairs ...string) map[string][]string {
	out := map[string][]string{}
	for i := 0; i < len(pairs); i += 2 {
		out[pairs[i]] = []string{pairs[i+1]}
	}
	return out
}

func TestBuiltinPolicyAndOvernightSchedule(t *testing.T) {
	a, _ := newTestApp(t)
	c := a.Config()
	c.NativeMask = 1 << 2
	if a.classify("sub.metrics.apple.com", c) != 6 {
		t.Fatal("native tracker filter missing")
	}
	c.AppsMask = 1
	if a.classify("tiktok.com", c) != 3 {
		t.Fatal("application filter missing")
	}
	c.Allow = []string{"tiktok.com"}
	if a.classify("child.tiktok.com", c) != 4 {
		t.Fatal("allow rule did not take precedence")
	}
	c.Bedtime = true
	c.BedStart = 22
	c.BedEnd = 7
	if !bedtime(c, time.Date(2026, 1, 1, 23, 0, 0, 0, time.Local)) || !bedtime(c, time.Date(2026, 1, 1, 6, 0, 0, 0, time.Local)) || bedtime(c, time.Date(2026, 1, 1, 12, 0, 0, 0, time.Local)) {
		t.Fatal("overnight schedule incorrect")
	}
	if err := publicURL("https://example.org/" + strings.Repeat("x", 2048)); err == nil {
		t.Fatal("oversized URL accepted")
	}
}
