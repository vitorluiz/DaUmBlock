package app

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func dualStackTestAddresses(t *testing.T) (string, string) {
	t.Helper()
	v4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer v4.Close()
	_, port, _ := net.SplitHostPort(v4.Addr().String())
	v6, err := net.Listen("tcp6", "[::1]:"+port)
	if err != nil {
		t.Fatalf("IPv6 loopback is required for this test: %v", err)
	}
	defer v6.Close()
	for _, address := range []string{v4.Addr().String(), v6.Addr().String()} {
		family := "udp4"
		if strings.HasPrefix(address, "[") {
			family = "udp6"
		}
		conn, err := net.ListenPacket(family, address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
	}
	return v4.Addr().String(), v6.Addr().String()
}

func TestDNSIPv4AndIPv6Listeners(t *testing.T) {
	a, parent := newTestApp(t)
	a.upstream = new(fakeUpstream)
	if err := a.change(func(c *Config) error { c.Deny = []string{"ads.example"}; return nil }); err != nil {
		t.Fatal(err)
	}
	v4, v6 := dualStackTestAddresses(t)
	_, port, _ := net.SplitHostPort(v6)
	// An IPv6 wildcard must not claim the IPv4 port or collide with local stubs.
	a.DNSAddress = v4 + ",[::]:" + port
	ctx, cancel := context.WithCancel(parent)
	done := make(chan error, 1)
	go func() { done <- a.ServeDNS(ctx, a.DNSAddress); close(done) }()
	stop := func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("listeners did not stop")
		}
	}
	t.Cleanup(stop)
	for _, family := range []string{"4", "6"} {
		address := v4
		if family == "6" {
			address = v6
		}
		for _, protocol := range []string{"udp", "tcp"} {
			for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
				q := new(dns.Msg)
				q.SetQuestion("child.ads.example.", qtype)
				client := dns.Client{Net: protocol + family, Timeout: 100 * time.Millisecond}
				deadline := time.Now().Add(2 * time.Second)
				var reply *dns.Msg
				var err error
				for {
					reply, _, err = client.Exchange(q, address)
					if err == nil || time.Now().After(deadline) {
						break
					}
					time.Sleep(10 * time.Millisecond)
				}
				if err != nil {
					t.Fatalf("%s IPv%s: %v", protocol, family, err)
				}
				if reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 {
					t.Fatalf("%s IPv%s: block failed: %s", protocol, family, reply)
				}
				switch rr := reply.Answer[0].(type) {
				case *dns.A:
					if !rr.A.IsUnspecified() {
						t.Fatal("A response was not blocked")
					}
				case *dns.AAAA:
					if !rr.AAAA.IsUnspecified() {
						t.Fatal("AAAA response was not blocked")
					}
				default:
					t.Fatalf("unexpected response: %T", rr)
				}
			}
		}
	}
	q := new(dns.Msg)
	q.SetQuestion("allowed.example.", dns.TypeA)
	if reply, _, err := (&dns.Client{Net: "tcp6", Timeout: time.Second}).Exchange(q, v6); err != nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 {
		t.Fatalf("IPv6 forwarding failed: %v, %v", reply, err)
	}
	if a.dnsPort() == 0 {
		t.Fatal("dashboard lost the DNS port")
	}
	stop()
	for _, pair := range [][2]string{{"udp4", v4}, {"udp6", v6}} {
		conn, err := net.ListenPacket(pair[0], pair[1])
		if err != nil {
			t.Fatalf("listener leaked after shutdown: %v", err)
		}
		conn.Close()
	}
}

func TestDNSListenerFailureReleasesEarlierBindings(t *testing.T) {
	a, ctx := newTestApp(t)
	v4, v6 := dualStackTestAddresses(t)
	busy, err := net.Listen("tcp6", v6)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if err := a.ServeDNS(ctx, v4+","+v6); err == nil {
		t.Fatal("occupied second TCP endpoint was ignored")
	}
	for _, pair := range [][2]string{{"udp4", v4}, {"udp6", v6}} {
		conn, err := net.ListenPacket(pair[0], pair[1])
		if err != nil {
			t.Fatalf("failed startup leaked a UDP listener: %v", err)
		}
		conn.Close()
	}
	listener, err := net.Listen("tcp4", v4)
	if err != nil {
		t.Fatalf("failed startup leaked an earlier TCP listener: %v", err)
	}
	listener.Close()
}
