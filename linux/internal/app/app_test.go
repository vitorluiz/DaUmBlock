package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vitorluiz/DaUmBlock/linux/internal/hashstore"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func listResponse(text string) *http.Response {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(text))}
}
func newTestApp(t *testing.T) (*App, context.Context) {
	t.Helper()
	a, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.DownloadClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) { return listResponse("ads.example\n"), nil })}
	if err = a.change(func(c *Config) error { c.Lists = []List{}; return nil }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		if err := a.Close(); err != nil {
			t.Error(err)
		}
	})
	return a, ctx
}
func apiRequest(handler http.Handler, method, path string, form url.Values, cookie *http.Cookie, csrf bool) *httptest.ResponseRecorder {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, "http://localhost"+path, body)
	r.RemoteAddr = "127.0.0.1:12345"
	if csrf {
		r.Header.Set("X-Requested-With", "DaUmBlock")
	}
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}
func decode(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("invalid JSON (%d): %s", w.Code, w.Body.String())
	}
	return out
}
func setup(t *testing.T, a *App, ctx context.Context) (http.Handler, *http.Cookie) {
	t.Helper()
	handler := a.Handler(ctx, "10.0.0.119")
	w := apiRequest(handler, "POST", "/api/setup/account", url.Values{"user": {"admin"}, "pass": {"a-long-test-password"}}, nil, true)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatal("missing session cookie")
	}
	return handler, cookies[0]
}

func TestWebSetupAuthenticationAndPersistence(t *testing.T) {
	a, ctx := newTestApp(t)
	h := a.Handler(ctx, "10.0.0.119")
	w := apiRequest(h, "GET", "/", nil, nil, false)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "DáUmBlock") {
		t.Fatalf("panel unavailable: %d", w.Code)
	}
	if w = apiRequest(h, "GET", "/api/dashboard", nil, nil, false); w.Code != 401 {
		t.Fatal("dashboard is public")
	}
	if w = apiRequest(h, "POST", "/api/setup/account", url.Values{"user": {"admin"}, "pass": {"a-long-test-password"}}, nil, false); w.Code != 403 {
		t.Fatal("CSRF accepted")
	}
	r := httptest.NewRequest("POST", "http://localhost/api/setup/account", strings.NewReader("user=admin&pass=a-long-test-password"))
	r.RemoteAddr = "10.0.0.9:1234"
	r.Header.Set("X-Requested-With", "DaUmBlock")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("remote account claiming accepted")
	}
	h, cookie := setup(t, a, ctx)
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("unsafe cookie")
	}
	w = apiRequest(h, "GET", "/api/dashboard", nil, cookie, false)
	if w.Code != 200 || decode(t, w)["platform"] != "linux" {
		t.Fatal("authenticated dashboard failed")
	}
	w = apiRequest(h, "GET", "/api/settings", nil, cookie, false)
	if strings.Contains(w.Body.String(), a.Config().Password) || strings.Contains(w.Body.String(), "passwordHash") {
		t.Fatal("password hash leaked")
	}
	w = apiRequest(h, "POST", "/api/rules/add", url.Values{"type": {"deny"}, "domain": {"ads.example"}}, cookie, true)
	if w.Code != 200 || a.classify("child.ads.example", a.Config()) != 2 {
		t.Fatal("manual rule did not apply")
	}
	w = apiRequest(h, "POST", "/api/lists/add", url.Values{"name": {"private"}, "url": {"https://127.0.0.1/secret"}}, cookie, true)
	if w.Code != 400 {
		t.Fatal("private source accepted")
	}
	r = httptest.NewRequest("POST", "http://localhost/api/protection", strings.NewReader("mode=off"))
	r.RemoteAddr = "127.0.0.1:1234"
	r.AddCookie(cookie)
	r.Header.Set("X-Requested-With", "DaUmBlock")
	r.Header.Set("Origin", "https://attacker.example")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("cross-origin write accepted")
	}
	r = httptest.NewRequest("GET", "http://rebind.attacker.example/api/status", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("DNS rebinding Host accepted")
	}
	path := filepath.Join(a.dir, "config.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0600 || strings.Contains(string(data), "a-long-test-password") {
		t.Fatal("unsafe credential persistence")
	}
	reloaded, err := readConfig(path)
	if err != nil || !passwordMatches(reloaded, "admin", "a-long-test-password") {
		t.Fatal("credential reload failed")
	}
	w = apiRequest(h, "POST", "/api/logout", nil, cookie, true)
	if w.Code != 200 {
		t.Fatal("logout failed")
	}
	if w = apiRequest(h, "GET", "/api/dashboard", nil, cookie, false); w.Code != 401 {
		t.Fatal("session survived logout")
	}
}

func TestLoginRateLimitAndExpiredSession(t *testing.T) {
	a, ctx := newTestApp(t)
	h, cookie := setup(t, a, ctx)
	a.mu.Lock()
	s := a.sessions[cookie.Value]
	s.Expires = time.Now().Add(-time.Minute)
	a.sessions[cookie.Value] = s
	a.mu.Unlock()
	if w := apiRequest(h, "GET", "/api/dashboard", nil, cookie, false); w.Code != 401 {
		t.Fatal("expired session accepted")
	}
	for i := 0; i < 5; i++ {
		apiRequest(h, "POST", "/api/login", url.Values{"user": {"admin"}, "pass": {"incorrect"}}, nil, true)
	}
	if w := apiRequest(h, "POST", "/api/login", url.Values{"user": {"admin"}, "pass": {"a-long-test-password"}}, nil, true); w.Code != 429 {
		t.Fatal("login was not throttled")
	}
}

func waitSync(t *testing.T, a *App) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !a.SyncStatus().Running {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("sync did not finish")
}

func TestSyncPreservesOldStoreOnDownloadFailure(t *testing.T) {
	a, ctx := newTestApp(t)
	if _, err := Import(a.dir, []io.Reader{strings.NewReader("old.example\n")}); err != nil {
		t.Fatal(err)
	}
	s, err := hashstore.Open(filepath.Join(a.dir, "lists"))
	if err != nil {
		t.Fatal(err)
	}
	a.store = s
	a.change(func(c *Config) error {
		c.Lists = []List{{Name: "test", URL: "https://example.org/hosts", Enabled: true}}
		return nil
	})
	a.DownloadClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("unavailable"))}, nil
	})}
	a.StartSync(ctx)
	waitSync(t, a)
	if !a.SyncStatus().HadError || a.classify("old.example", a.Config()) != 1 {
		t.Fatal("failed update discarded protection")
	}
	a.DownloadClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) { return listResponse("new.example\n"), nil })}
	a.StartSync(ctx)
	waitSync(t, a)
	if a.SyncStatus().HadError || a.classify("old.example", a.Config()) != 0 || a.classify("new.example", a.Config()) != 1 {
		t.Fatal("successful replacement failed")
	}
}

func TestConfigChangeDuringSyncCannotRestoreDisabledList(t *testing.T) {
	a, ctx := newTestApp(t)
	a.change(func(c *Config) error {
		c.Lists = []List{{Name: "test", URL: "https://example.org/list", Enabled: true}}
		return nil
	})
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	a.DownloadClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		once.Do(func() { close(started) })
		<-release
		return listResponse("disabled.example\n"), nil
	})}
	a.StartSync(ctx)
	<-started
	a.change(func(c *Config) error { c.Lists[0].Enabled = false; return nil })
	close(release)
	waitSync(t, a)
	count, _ := a.HashStats()
	if count != 0 || a.SyncStatus().HadError {
		t.Fatal("stale update restored disabled list")
	}
}

type fakeUpstream struct {
	calls atomic.Int32
	fail  bool
}

func (f *fakeUpstream) Exchange(ctx context.Context, q *dns.Msg, c Config) (*dns.Msg, error) {
	f.calls.Add(1)
	if f.fail {
		return nil, errors.New("unavailable")
	}
	answer := new(dns.Msg)
	answer.SetReply(q)
	answer.RecursionAvailable = true
	answer.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("203.0.113.7")}}
	return answer, nil
}

func startDNS(t *testing.T, a *App, ctx context.Context) string {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp", udp.LocalAddr().String())
	if err != nil {
		udp.Close()
		t.Fatal(err)
	}
	h := a.DNSHandler(ctx)
	ready := make(chan struct{}, 2)
	servers := []*dns.Server{{PacketConn: udp, Handler: h, UDPSize: 4096}, {Listener: tcp, Handler: h}}
	for _, server := range servers {
		server.NotifyStartedFunc = func() { ready <- struct{}{} }
		go server.ActivateAndServe()
	}
	<-ready
	<-ready
	t.Cleanup(func() {
		for _, server := range servers {
			server.Shutdown()
		}
	})
	return udp.LocalAddr().String()
}

func TestDNSOnUDPAndTCPWithRulesCacheAndPrivacy(t *testing.T) {
	a, ctx := newTestApp(t)
	up := new(fakeUpstream)
	a.upstream = up
	a.change(func(c *Config) error {
		c.Deny = []string{"ads.example"}
		c.Allow = []string{"allowed.ads.example"}
		return nil
	})
	address := startDNS(t, a, ctx)
	query := func(network, domain string, qtype uint16) *dns.Msg {
		t.Helper()
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(domain), qtype)
		client := dns.Client{Net: network, Timeout: time.Second}
		reply, _, err := client.Exchange(q, address)
		if err != nil {
			t.Fatal(err)
		}
		if reply.Id != q.Id {
			t.Fatal("transaction ID changed")
		}
		return reply
	}
	for _, network := range []string{"udp", "tcp"} {
		r := query(network, "child.ads.example", dns.TypeA)
		if len(r.Answer) != 1 || !r.Answer[0].(*dns.A).A.Equal(net.IPv4zero) {
			t.Fatal("A query not blocked")
		}
	}
	query("udp", "allowed.ads.example", dns.TypeA)
	before := up.calls.Load()
	query("tcp", "allowed.ads.example", dns.TypeA)
	if up.calls.Load() != before {
		t.Fatal("cache missed")
	}
	a.change(func(c *Config) error { c.BlockMode = 1; return nil })
	if query("udp", "ads.example", dns.TypeAAAA).Rcode != dns.RcodeNameError {
		t.Fatal("AAAA query not blocked")
	}
	a.change(func(c *Config) error { c.SafeSearch = true; return nil })
	if !query("tcp", "www.google.com", dns.TypeA).Answer[0].(*dns.A).A.Equal(net.ParseIP("216.239.38.120")) {
		t.Fatal("SafeSearch rewrite failed")
	}
	if len(query("udp", "www.google.com", dns.TypeAAAA).Answer) != 0 {
		t.Fatal("AAAA bypassed SafeSearch")
	}
	up.fail = true
	a.cache.Clear()
	if query("udp", "failure.example", dns.TypeA).Rcode != dns.RcodeServerFailure {
		t.Fatal("upstream failure was not SERVFAIL")
	}
}

func TestCacheAgesTTLAndSeparatesDNSSEC(t *testing.T) {
	c := NewCache()
	q := new(dns.Msg)
	q.SetQuestion("example.org.", dns.TypeA)
	answer := new(dns.Msg)
	answer.SetReply(q)
	answer.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeA, Class: 1, Ttl: 60}, A: net.ParseIP("203.0.113.8")}}
	c.Put(q, answer)
	c.mu.Lock()
	key := cacheKey(q)
	entry := c.entries[key]
	entry.created = time.Now().Add(-10 * time.Second)
	c.entries[key] = entry
	c.mu.Unlock()
	q.Id++
	hit := c.Get(q)
	if hit == nil || hit.Id != q.Id || hit.Answer[0].Header().Ttl > 50 {
		t.Fatal("cached ID/TTL incorrect")
	}
	q.SetEdns0(1232, true)
	if c.Get(q) != nil {
		t.Fatal("DO flag ignored in cache key")
	}
}

func TestPublicNetworkGuardsAndDoHDoesNotDowngrade(t *testing.T) {
	for _, raw := range []string{"http://example.org/list", "https://127.0.0.1/list", "https://[::ffff:127.0.0.1]/list", "https://100.64.1.1/list", "https://user:pass@example.org/list", "https://localhost/list", "https://example.org:8080/list"} {
		if publicURL(raw) == nil {
			t.Fatal("unsafe URL accepted:", raw)
		}
	}
	for _, raw := range []string{"https://example.org/list", "https://dns.quad9.net/dns-query"} {
		if err := publicURL(raw); err != nil {
			t.Fatal(err)
		}
	}
	c := DefaultConfig()
	var calls atomic.Int32
	n := &NetworkUpstream{bootstrap: c.Upstream1, client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) { calls.Add(1); return nil, errors.New("TLS unavailable") })}}
	q := new(dns.Msg)
	q.SetQuestion("example.org.", dns.TypeA)
	if _, err := n.Exchange(context.Background(), q, c); err == nil || calls.Load() != 2 {
		t.Fatal("encrypted failover did not stay on HTTPS")
	}
}
