package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type Upstream interface {
	Exchange(context.Context, *dns.Msg, Config) (*dns.Msg, error)
}
type NetworkUpstream struct {
	mu        sync.Mutex
	bootstrap string
	client    *http.Client
}

func (n *NetworkUpstream) httpClient(bootstrap string) *http.Client {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.client == nil || n.bootstrap != bootstrap {
		if n.client != nil {
			n.client.CloseIdleConnections()
		}
		n.client = secureHTTPClient(bootstrap, 3*time.Second)
		n.bootstrap = bootstrap
	}
	return n.client
}

func (n *NetworkUpstream) Exchange(ctx context.Context, query *dns.Msg, c Config) (*dns.Msg, error) {
	request := query.Copy()
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	request.Id = binary.BigEndian.Uint16(id[:])
	var last error
	for _, target := range []string{c.DoH1, c.DoH2} {
		if c.UpstreamMode != 0 {
			break
		}
		if target == "" {
			continue
		}
		if err := publicURL(target); err != nil {
			last = err
			continue
		}
		raw, err := request.Pack()
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(raw))
		if err != nil {
			last = err
			continue
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := n.httpClient(c.Upstream1).Do(req)
		if err != nil {
			last = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || len(body) > 65535 || !strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "application/dns-message") {
			last = errors.New("invalid DoH response")
			continue
		}
		answer := new(dns.Msg)
		if err = answer.Unpack(body); err != nil {
			last = err
			continue
		}
		if err = validateAnswer(request, answer); err != nil {
			last = err
			continue
		}
		answer.Id = query.Id
		return answer, nil
	}
	// Encrypted mode never silently downgrades to plaintext after an HTTPS error.
	if c.UpstreamMode == 0 {
		if last == nil {
			last = errors.New("no DoH upstream configured")
		}
		return nil, last
	}
	for _, target := range []string{c.Upstream1, c.Upstream2} {
		if target == "" {
			continue
		}
		address := net.JoinHostPort(target, "53")
		client := &dns.Client{Net: "udp", Timeout: 2 * time.Second, UDPSize: 4096}
		answer, _, err := client.ExchangeContext(ctx, request, address)
		if err == nil && answer.Truncated {
			client.Net = "tcp"
			answer, _, err = client.ExchangeContext(ctx, request, address)
		}
		if err != nil {
			last = err
			continue
		}
		if err = validateAnswer(request, answer); err != nil {
			last = err
			continue
		}
		answer.Id = query.Id
		return answer, nil
	}
	if last == nil {
		last = errors.New("no upstream configured")
	}
	return nil, last
}

func validateAnswer(query, answer *dns.Msg) error {
	if !answer.Response || answer.Id != query.Id || answer.Opcode != query.Opcode || len(answer.Question) != 1 || len(query.Question) != 1 {
		return errors.New("mismatched DNS response")
	}
	a, b := query.Question[0], answer.Question[0]
	if !strings.EqualFold(a.Name, b.Name) || a.Qtype != b.Qtype || a.Qclass != b.Qclass {
		return errors.New("mismatched DNS question")
	}
	return nil
}

func safeRedirect(domain string, c Config) net.IP {
	if c.YouTube > 0 {
		switch domain {
		case "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com", "youtube.googleapis.com", "www.youtube-nocookie.com":
			if c.YouTube == 2 {
				return net.ParseIP("216.239.38.120")
			}
			return net.ParseIP("216.239.38.119")
		}
	}
	if c.SafeSearch {
		switch domain {
		case "www.google.com", "google.com", "www.google.com.br", "google.com.br":
			return net.ParseIP("216.239.38.120")
		case "www.bing.com", "bing.com":
			return net.ParseIP("204.79.197.220")
		}
	}
	return nil
}

type DNSHandler struct {
	app   *App
	slots chan struct{}
	ctx   context.Context
}

func (a *App) DNSHandler(ctx context.Context) *DNSHandler {
	return &DNSHandler{a, make(chan struct{}, 64), ctx}
}

func (h *DNSHandler) ServeDNS(w dns.ResponseWriter, request *dns.Msg) {
	answer := new(dns.Msg)
	answer.SetReply(request)
	answer.RecursionAvailable = true
	host, _, err := net.SplitHostPort(w.RemoteAddr().String())
	if err != nil {
		return
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return
	}
	ip = ip.Unmap()
	if !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
		answer.Rcode = dns.RcodeRefused
		w.WriteMsg(answer)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		answer.Rcode = dns.RcodeServerFailure
		w.WriteMsg(answer)
		return
	}
	if request.Response || request.Opcode != dns.OpcodeQuery || len(request.Question) != 1 {
		answer.Rcode = dns.RcodeFormatError
		w.WriteMsg(answer)
		return
	}
	q := request.Question[0]
	domain := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	if len(domain) > 253 {
		answer.Rcode = dns.RcodeFormatError
		w.WriteMsg(answer)
		return
	}
	started := time.Now()
	status := 0
	c := h.app.Config()
	if active, _, _ := h.app.Protection(); active && q.Qclass == dns.ClassINET {
		if target := safeRedirect(domain, c); target != nil {
			status = 8
			if q.Qtype == dns.TypeA {
				answer.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: target}}
			}
			goto send
		}
		status = h.app.classify(domain, c)
		if blocked(status) && q.Qtype == dns.TypeAAAA && !c.BlockIPv6 {
			status = 0
		}
		if blocked(status) {
			if c.BlockMode == 1 {
				answer.Rcode = dns.RcodeNameError
			} else {
				switch q.Qtype {
				case dns.TypeA:
					answer.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4zero}}
				case dns.TypeAAAA:
					answer.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.IPv6zero}}
				}
			}
			goto send
		}
	}
	if c.Cache {
		if hit := h.app.cache.Get(request); hit != nil {
			answer = hit
			status = 5
			goto send
		}
	}
	{
		ctx, cancel := context.WithTimeout(h.ctx, 5*time.Second)
		defer cancel()
		upstream, e := h.app.upstream.Exchange(ctx, request, c)
		if e != nil {
			answer.Rcode = dns.RcodeServerFailure
			status = 10
		} else {
			answer = upstream
			if c.Cache {
				h.app.cache.Put(request, answer)
			}
		}
	}
send:
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		size := uint16(512)
		if opt := request.IsEdns0(); opt != nil {
			size = max(uint16(512), min(opt.UDPSize(), uint16(4096)))
		}
		answer.Truncate(int(size))
	}
	w.WriteMsg(answer)
	h.app.stats.Record(domain, host, q.Qtype, status, time.Since(started), c.UpstreamMode == 0 && (status == 0 || status == 4))
}

func dnsListenAddresses(raw string) ([]string, error) {
	addresses := strings.Split(raw, ",")
	if len(addresses) > 8 {
		return nil, errors.New("at most eight DNS listen addresses are supported")
	}
	port := -1
	for i, address := range addresses {
		address = strings.TrimSpace(address)
		_, text, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid DNS listen address %q: %w", address, err)
		}
		n, err := strconv.Atoi(text)
		if err != nil || n < 0 || n > 65535 {
			return nil, fmt.Errorf("invalid DNS listen port in %q", address)
		}
		if port != -1 && n != port {
			return nil, errors.New("all DNS listen addresses must use the same port")
		}
		port = n
		addresses[i] = address
	}
	return addresses, nil
}

// ServeDNS listens on UDP and TCP at each comma-separated address. Explicit
// IPv6 sockets are IPv6-only so they can coexist with IPv4 and local DNS stubs.
func (a *App) ServeDNS(ctx context.Context, address string) error {
	addresses, err := dnsListenAddresses(address)
	if err != nil {
		return err
	}
	var bindings []io.Closer
	defer func() {
		for _, binding := range bindings {
			binding.Close()
		}
	}()
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	handler := a.DNSHandler(serveCtx)
	connections := make(chan struct{}, 64)
	servers := make([]*dns.Server, 0, len(addresses)*2)
	for _, address := range addresses {
		udpNetwork, tcpNetwork := "udp", "tcp"
		host, _, _ := net.SplitHostPort(address)
		if ip, e := netip.ParseAddr(host); e == nil {
			if ip.Is6() {
				udpNetwork, tcpNetwork = "udp6", "tcp6"
			} else {
				udpNetwork, tcpNetwork = "udp4", "tcp4"
			}
		}
		udp, e := net.ListenPacket(udpNetwork, address)
		if e != nil {
			return fmt.Errorf("DNS UDP %s: %w", address, e)
		}
		bindings = append(bindings, udp)
		// Let :0 bind both transports to the same selected port.
		tcp, e := net.Listen(tcpNetwork, udp.LocalAddr().String())
		if e != nil {
			return fmt.Errorf("DNS TCP %s: %w", address, e)
		}
		bindings = append(bindings, tcp)
		servers = append(servers,
			&dns.Server{PacketConn: udp, Handler: handler, UDPSize: 4096, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second},
			&dns.Server{Listener: &limitedListener{Listener: tcp, slots: connections}, Handler: handler, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: func() time.Duration { return 5 * time.Second }, MaxTCPQueries: 16})
	}
	results := make(chan error, len(servers))
	ready := make(chan struct{}, len(servers))
	for _, server := range servers {
		var once sync.Once
		markReady := func() { once.Do(func() { ready <- struct{}{} }) }
		server.NotifyStartedFunc = markReady
		go func() {
			e := server.ActivateAndServe()
			markReady()
			results <- e
		}()
	}
	for range servers {
		<-ready
	}
	select {
	case <-ctx.Done():
		err = nil
	case err = <-results:
	}
	cancel()
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, server := range servers {
		server.ShutdownContext(shutdown)
	}
	return err
}

type limitedListener struct {
	net.Listener
	slots chan struct{}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	select {
	case l.slots <- struct{}{}:
		return &limitedConn{Conn: c, release: func() { <-l.slots }}, nil
	default:
		c.Close()
		return nil, temporaryError{}
	}
}

type temporaryError struct{}

func (temporaryError) Error() string   { return "TCP connection limit" }
func (temporaryError) Temporary() bool { return true }
func (temporaryError) Timeout() bool   { return false }

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error { err := c.Conn.Close(); c.once.Do(c.release); return err }

func ValidateDNS(c Config) error {
	if c.UpstreamMode != 0 && c.UpstreamMode != 1 {
		return errors.New("modo DNS inválido")
	}
	for _, ip := range []string{c.Upstream1, c.Upstream2} {
		if ip == "" {
			continue
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil || addr.IsUnspecified() || addr.IsMulticast() {
			return fmt.Errorf("IP de upstream inválido: %s", ip)
		}
	}
	if c.Upstream1 == "" {
		return errors.New("informe o DNS UDP/bootstrap primário")
	}
	if c.UpstreamMode == 0 {
		if err := publicURL(c.DoH1); err != nil {
			return err
		}
		if c.DoH2 != "" {
			if err := publicURL(c.DoH2); err != nil {
				return err
			}
		}
	}
	return nil
}
