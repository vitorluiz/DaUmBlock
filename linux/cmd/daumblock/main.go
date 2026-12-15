package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/vitorluiz/DaUmBlock/linux/internal/app"
	"github.com/vitorluiz/DaUmBlock/linux/internal/hashstore"
)

var version = "development"

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: daumblock serve|import|check|version [options]")
	}
	if args[0] == "version" {
		fmt.Println("DaUmBlock Linux", version)
		return nil
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dir := f.String("data", "./data", "private application state directory")
	dnsAddress := f.String("dns", "127.0.0.1:5353", "comma-separated DNS listen addresses on the same port (UDP and TCP)")
	httpAddress := f.String("http", "127.0.0.1:3000", "web panel listen address")
	advertise := f.String("advertise-ip", "", "LAN IP displayed in the panel")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	state, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	switch args[0] {
	case "import":
		if len(f.Args()) == 0 {
			return errors.New("pass at least one local domain/hosts/filter list")
		}
		readers := make([]io.Reader, 0, len(f.Args()))
		for _, name := range f.Args() {
			file, err := os.Open(name)
			if err != nil {
				return err
			}
			defer file.Close()
			readers = append(readers, file)
		}
		count, err := app.Import(state, readers)
		if err != nil {
			return err
		}
		fmt.Printf("Published %d unique domain hashes\n", count)
		return nil
	case "check":
		s, err := hashstore.Open(filepath.Join(state, "lists"))
		if err != nil {
			return err
		}
		defer s.Close()
		for _, raw := range f.Args() {
			domain, ok := hashstore.Normalize(raw)
			if !ok {
				return fmt.Errorf("invalid domain: %s", raw)
			}
			fmt.Printf("%s blocked=%t\n", domain, s.Contains(domain))
		}
		fmt.Printf("hashes=%d data_bytes=%d bloom_bytes=%d\n", s.Count, uint64(s.Count)*8, hashstore.BloomBytes)
		return nil
	case "serve":
		if len(f.Args()) > 0 {
			return errors.New("unexpected positional arguments")
		}
		debug.SetMemoryLimit(128 << 20)
		a, err := app.New(state)
		if err != nil {
			return err
		}
		a.DNSAddress = *dnsAddress
		if err = app.ValidateDNS(a.Config()); err != nil {
			a.Close()
			return err
		}
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		ip := *advertise
		if ip == "" {
			ip = advertiseIP(*dnsAddress)
		}
		listener, err := net.Listen("tcp", *httpAddress)
		if err != nil {
			a.Close()
			return err
		}
		web := &http.Server{Handler: a.Handler(ctx, ip), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
		results := make(chan error, 2)
		go func() { results <- web.Serve(listener) }()
		go func() { results <- a.ServeDNS(ctx, *dnsAddress) }()
		maintenanceDone := make(chan struct{})
		go func() { defer close(maintenanceDone); a.Maintenance(ctx) }()
		log.Printf("DaUmBlock Linux %s; DNS=%s; panel=http://%s", version, *dnsAddress, listener.Addr())
		log.Print("First account creation is local-only; use the SSH tunnel documented in linux/README.md.")
		completed := 0
		select {
		case <-ctx.Done():
			err = nil
		case err = <-results:
			completed++
			if errors.Is(err, http.ErrServerClosed) {
				err = nil
			}
		}
		cancel()
		shutdown, stop := context.WithTimeout(context.Background(), 6*time.Second)
		defer stop()
		web.Shutdown(shutdown)
		for completed < 2 {
			select {
			case <-results:
				completed++
			case <-shutdown.Done():
				completed = 2
				if err == nil {
					err = shutdown.Err()
				}
			}
		}
		<-maintenanceDone
		if closeErr := a.Close(); err == nil {
			err = closeErr
		}
		return err
	default:
		return errors.New("unknown command: " + args[0])
	}
}

func advertiseIP(listen string) string {
	listen, _, _ = strings.Cut(listen, ",")
	listen = strings.TrimSpace(listen)
	host, _, _ := net.SplitHostPort(listen)
	if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() && !ip.IsLoopback() {
		return host
	}
	addresses, _ := net.InterfaceAddrs()
	for _, address := range addresses {
		prefix, _, _ := strings.Cut(address.String(), "/")
		ip := net.ParseIP(prefix)
		if ip != nil && ip.To4() != nil && ip.IsPrivate() {
			return ip.String()
		}
	}
	return "127.0.0.1"
}
