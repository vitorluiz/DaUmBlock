package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vitorluiz/DaUmBlock/linux/internal/hashstore"
)

type loginFailure struct {
	Count          int
	Until, Updated time.Time
}

func jsonReply(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}
func ok(w http.ResponseWriter) { jsonReply(w, 200, map[string]any{"ok": true}) }
func apiError(w http.ResponseWriter, status int, err error) {
	jsonReply(w, status, map[string]any{"ok": false, "error": err.Error()})
}

func requestHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	return strings.Trim(strings.ToLower(host), "[]")
}

func (a *App) dnsPort() int {
	first, _, _ := strings.Cut(a.DNSAddress, ",")
	_, port, _ := net.SplitHostPort(strings.TrimSpace(first))
	n, _ := strconv.Atoi(port)
	return n
}
func localHostAllowed(r *http.Request) bool {
	host := requestHost(r)
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	name, _ := os.Hostname()
	return host == "localhost" || host == strings.ToLower(name) || host == strings.ToLower(name)+".local"
}
func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && strings.EqualFold(u.Host, r.Host) && (u.Scheme == "http" || u.Scheme == "https")
}
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	return host
}

func (a *App) authenticated(r *http.Request) bool {
	cookie, err := r.Cookie("sid")
	if err != nil || len(cookie.Value) != 64 {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[cookie.Value]
	if !ok {
		return false
	}
	if time.Now().After(s.Expires) || s.Credential != a.config.Password {
		delete(a.sessions, cookie.Value)
		return false
	}
	return true
}
func (a *App) newSession(w http.ResponseWriter, r *http.Request, credential string) error {
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return err
	}
	value := hex.EncodeToString(token)
	a.mu.Lock()
	if credential != a.config.Password {
		a.mu.Unlock()
		return errors.New("conta alterada; entre novamente")
	}
	if len(a.sessions) >= 8 {
		key := ""
		var oldest time.Time
		for k, s := range a.sessions {
			if key == "" || s.Expires.Before(oldest) {
				key = k
				oldest = s.Expires
			}
		}
		delete(a.sessions, key)
	}
	a.sessions[value] = session{time.Now().Add(24 * time.Hour), credential}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: value, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil, MaxAge: 86400})
	return nil
}

// Handler reuses the ESP32 API contract while leaving host networking and SSH
// under the operating system's control. No endpoint executes shell commands.
func (a *App) Handler(ctx context.Context, advertise string) http.Handler {
	static, _ := fs.Sub(assets, "assets")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://adguardteam.github.io; frame-ancestors 'none'; base-uri 'none'")
		if !localHostAllowed(r) {
			apiError(w, 403, errors.New("hostname do painel não permitido; use o IP local do servidor"))
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			path := r.URL.Path
			if path == "/" {
				path = "/index.html"
			}
			if path == "/favicon.ico" {
				path = "/logo-icon.png"
			}
			if path != "/index.html" && path != "/logo-full.png" && path != "/logo-icon.png" && path != "/linux.js" {
				http.NotFound(w, r)
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.WriteHeader(405)
				return
			}
			body, err := fs.ReadFile(static, strings.TrimPrefix(path, "/"))
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Cache-Control", "no-cache")
			http.ServeContent(w, r, path, time.Time{}, bytes.NewReader(body))
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		public := r.URL.Path == "/api/status" || r.URL.Path == "/api/login" || r.URL.Path == "/api/setup/account"
		read := r.URL.Path == "/api/status" || r.URL.Path == "/api/dashboard" || r.URL.Path == "/api/querylog" || r.URL.Path == "/api/lists" || r.URL.Path == "/api/rules" || r.URL.Path == "/api/settings" || r.URL.Path == "/api/sync/status"
		method := http.MethodPost
		if read {
			method = http.MethodGet
		}
		if r.Method != method {
			apiError(w, 405, errors.New("método não permitido"))
			return
		}
		if !read && (r.Header.Get("X-Requested-With") != "DaUmBlock" || !sameOrigin(r)) {
			apiError(w, 403, errors.New("requisição bloqueada por proteção CSRF"))
			return
		}
		if !public && !a.authenticated(r) {
			apiError(w, 401, errors.New("não autorizado"))
			return
		}
		if !read {
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			if err := r.ParseForm(); err != nil {
				apiError(w, 400, errors.New("formulário inválido ou muito grande"))
				return
			}
		}
		var err error
		switch r.URL.Path {
		case "/api/status":
			c := a.Config()
			count, _ := a.HashStats()
			name, _ := os.Hostname()
			jsonReply(w, 200, map[string]any{"platform": "linux", "dnsPort": a.dnsPort(), "accountCreated": c.Password != "", "wifiConfigured": true, "apMode": false, "authenticated": a.authenticated(r), "ip": advertise, "hostname": name, "uptimeSec": int(time.Since(a.started).Seconds()), "syncRunning": a.SyncStatus().Running, "totalHashes": count})
			return
		case "/api/setup/account":
			ip, _ := netip.ParseAddr(remoteIP(r))
			if !ip.IsLoopback() {
				apiError(w, 403, errors.New("crie a conta pelo túnel SSH local descrito na documentação"))
				return
			}
			user, password := strings.TrimSpace(r.Form.Get("user")), r.Form.Get("pass")
			select {
			case a.authSlots <- struct{}{}:
				defer func() { <-a.authSlots }()
			default:
				apiError(w, 429, errors.New("tente novamente em instantes"))
				return
			}
			var credential string
			credential, err = a.setCredentials(user, password, true)
			if err == nil {
				err = a.newSession(w, r, credential)
				if err == nil {
					a.StartSync(ctx)
				}
			}
		case "/api/login":
			a.login(w, r)
			return
		case "/api/logout":
			if cookie, e := r.Cookie("sid"); e == nil {
				a.mu.Lock()
				delete(a.sessions, cookie.Value)
				a.mu.Unlock()
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		case "/api/dashboard":
			jsonReply(w, 200, a.dashboard(advertise))
			return
		case "/api/querylog":
			snap := a.stats.Snapshot()
			c := a.Config()
			all := make([]map[string]any, 0, len(snap.Entries))
			denied := []map[string]any{}
			for _, e := range snap.Entries {
				v := map[string]any{"ts": e.TS, "domain": e.Domain, "client": e.Client, "clientName": c.Clients[e.Client].Name, "qtype": e.QType, "status": e.Status, "lat": e.Lat}
				all = append(all, v)
				if blocked(e.Status) {
					denied = append(denied, v)
				}
			}
			out := map[string]any{"blockedCount": len(denied)}
			view := r.URL.Query().Get("view")
			if view != "blocked" {
				out["entries"] = all
			}
			if view != "all" {
				out["blockedEntries"] = denied
			}
			jsonReply(w, 200, out)
			return
		case "/api/clients/rename":
			ip, e := netip.ParseAddr(r.Form.Get("ip"))
			icon, e2 := strconv.Atoi(r.Form.Get("icon"))
			name := strings.TrimSpace(r.Form.Get("name"))
			if e != nil || e2 != nil || icon < 0 || icon > 15 || len(name) > 64 {
				err = errors.New("nome, ícone ou IP inválido")
				break
			}
			err = a.change(func(c *Config) error {
				if len(c.Clients) >= 256 {
					if _, exists := c.Clients[ip.String()]; !exists {
						return errors.New("limite de nomes de aparelhos atingido")
					}
				}
				c.Clients[ip.String()] = Client{name, icon}
				return nil
			})
		case "/api/protection":
			mode := r.Form.Get("mode")
			if mode != "on" && mode != "off" && mode != "pause5" && mode != "pause30" {
				err = errors.New("modo inválido")
				break
			}
			if mode == "on" || mode == "off" {
				err = a.change(func(c *Config) error { c.Protection = mode == "on"; return nil })
			}
			if err == nil {
				a.mu.Lock()
				a.pauseUntil = time.Time{}
				if mode == "pause5" {
					a.pauseUntil = time.Now().Add(5 * time.Minute)
				} else if mode == "pause30" {
					a.pauseUntil = time.Now().Add(30 * time.Minute)
				}
				a.mu.Unlock()
			}
		case "/api/lists":
			c := a.Config()
			count, raw := a.HashStats()
			total, free := diskSpace(a.dir)
			jsonReply(w, 200, map[string]any{"lists": c.Lists, "totalHashes": count, "estRawBytes": raw, "fsTotal": total, "fsFree": free, "autoUpdateMode": c.UpdateMode})
			return
		case "/api/lists/add":
			name, address := strings.TrimSpace(r.Form.Get("name")), strings.TrimSpace(r.Form.Get("url"))
			if len(name) < 1 || len(name) > 64 {
				err = errors.New("nome da lista inválido")
				break
			}
			if err = publicURL(address); err != nil {
				break
			}
			err = a.change(func(c *Config) error {
				for i := range c.Lists {
					if c.Lists[i].URL == address {
						c.Lists[i].Enabled = true
						return nil
					}
				}
				if len(c.Lists) >= 16 {
					return errors.New("limite de 16 listas atingido")
				}
				c.Lists = append(c.Lists, List{Name: name, URL: address, Enabled: true})
				return nil
			})
			if err == nil {
				a.StartSync(ctx)
			}
		case "/api/lists/toggle", "/api/lists/delete":
			idx, e := strconv.Atoi(r.Form.Get("idx"))
			if e != nil {
				err = errors.New("índice inválido")
				break
			}
			err = a.change(func(c *Config) error {
				if idx < 0 || idx >= len(c.Lists) {
					return errors.New("índice inválido")
				}
				if r.URL.Path == "/api/lists/delete" {
					c.Lists = slices.Delete(c.Lists, idx, idx+1)
				} else {
					c.Lists[idx].Enabled = r.Form.Get("enabled") == "1"
				}
				return nil
			})
			if err == nil {
				a.StartSync(ctx)
			}
		case "/api/lists/schedule":
			value, e := integer(r, "mode", 0, 2)
			if e != nil {
				err = e
				break
			}
			err = a.change(func(c *Config) error { c.UpdateMode = value; return nil })
		case "/api/sync/start":
			if !a.StartSync(ctx) {
				apiError(w, 409, errors.New("atualização já em andamento"))
				return
			}
		case "/api/sync/status":
			jsonReply(w, 200, a.SyncStatus())
			return
		case "/api/rules":
			c := a.Config()
			jsonReply(w, 200, map[string]any{"nativeMask": c.NativeMask, "categoriesMask": c.CategoriesMask, "appsMask": c.AppsMask, "youtubeRestrict": c.YouTube, "safeSearch": c.SafeSearch, "bedtimeEnabled": c.Bedtime, "bedtimeStart": c.BedStart, "bedtimeEnd": c.BedEnd, "bedtimeActive": bedtime(c, time.Now()), "allow": c.Allow, "deny": c.Deny})
			return
		case "/api/rules/add", "/api/rules/remove":
			domain, valid := hashstore.Normalize(r.Form.Get("domain"))
			kind := r.Form.Get("type")
			if !valid || (kind != "allow" && kind != "deny") {
				err = errors.New("domínio ou tipo de regra inválido")
				break
			}
			err = a.change(func(c *Config) error {
				list := &c.Deny
				if kind == "allow" {
					list = &c.Allow
				}
				index := slices.Index(*list, domain)
				if r.URL.Path == "/api/rules/remove" {
					if index >= 0 {
						*list = slices.Delete(*list, index, index+1)
					}
				} else if index < 0 {
					if len(*list) >= 4096 {
						return errors.New("limite de regras atingido")
					}
					*list = append(*list, domain)
				}
				return nil
			})
		case "/api/filters/toggle":
			group := r.Form.Get("group")
			maxBit := map[string]int{"native": 6, "category": 3, "app": 19}
			limit, valid := maxBit[group]
			if !valid {
				err = errors.New("grupo inválido")
				break
			}
			bit, e := integer(r, "bit", 0, limit)
			if e != nil {
				err = e
				break
			}
			err = a.change(func(c *Config) error {
				mask := &c.NativeMask
				if group == "category" {
					mask = &c.CategoriesMask
				} else if group == "app" {
					mask = &c.AppsMask
				}
				if r.Form.Get("enabled") == "1" {
					*mask |= 1 << bit
				} else {
					*mask &^= 1 << bit
				}
				return nil
			})
			if err == nil && group != "app" {
				a.StartSync(ctx)
			}
		case "/api/parental":
			err = a.change(func(c *Config) error {
				for _, field := range []struct {
					name  string
					value *int
					max   int
				}{{"ytMode", &c.YouTube, 2}, {"bedStart", &c.BedStart, 23}, {"bedEnd", &c.BedEnd, 23}} {
					if r.Form.Has(field.name) {
						n, e := integer(r, field.name, 0, field.max)
						if e != nil {
							return e
						}
						*field.value = n
					}
				}
				if r.Form.Has("safeSearch") {
					c.SafeSearch = r.Form.Get("safeSearch") == "1"
				}
				if r.Form.Has("bedEnabled") {
					c.Bedtime = r.Form.Get("bedEnabled") == "1"
				}
				return nil
			})
		case "/api/settings":
			jsonReply(w, 200, a.settings())
			return
		case "/api/settings/dns":
			err = a.change(func(c *Config) error {
				mode, e := integer(r, "upmode", 0, 1)
				if e != nil {
					return e
				}
				blockMode, e := integer(r, "bmode", 0, 1)
				if e != nil {
					return e
				}
				c.UpstreamMode = mode
				c.BlockMode = blockMode
				c.DoH1 = strings.TrimSpace(r.Form.Get("doh1"))
				c.DoH2 = strings.TrimSpace(r.Form.Get("doh2"))
				c.Upstream1 = strings.TrimSpace(r.Form.Get("up1"))
				c.Upstream2 = strings.TrimSpace(r.Form.Get("up2"))
				c.Cache = r.Form.Get("cache") == "1"
				c.BlockIPv6 = r.Form.Get("ipv6") == "1"
				return ValidateDNS(*c)
			})
		case "/api/settings/retention":
			value, e := integer(r, "days", 1, 90)
			if e != nil {
				err = e
				break
			}
			err = a.change(func(c *Config) error { c.Retention = value; return nil })
			if err == nil {
				a.stats.Prune(value)
			}
		case "/api/settings/account":
			select {
			case a.authSlots <- struct{}{}:
				defer func() { <-a.authSlots }()
			default:
				apiError(w, 429, errors.New("tente novamente em instantes"))
				return
			}
			var credential string
			credential, err = a.setCredentials(strings.TrimSpace(r.Form.Get("user")), r.Form.Get("pass"), false)
			if err == nil {
				a.mu.Lock()
				a.sessions = map[string]session{}
				a.mu.Unlock()
				err = a.newSession(w, r, credential)
			}
		case "/api/cache/clear":
			a.cache.Clear()
		case "/api/system/reset-stats":
			a.stats.Reset()
			err = a.stats.Save(filepath.Join(a.dir, "stats.json"))
		default:
			apiError(w, 404, errors.New("recurso não disponível nesta plataforma"))
			return
		}
		if err != nil {
			apiError(w, 400, err)
			return
		}
		ok(w)
	})
}

func integer(r *http.Request, name string, lo, hi int) (int, error) {
	n, err := strconv.Atoi(r.Form.Get(name))
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("valor inválido para %s", name)
	}
	return n, nil
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	ip := remoteIP(r)
	now := time.Now()
	a.mu.Lock()
	failure := a.failures[ip]
	for k, v := range a.failures {
		if now.After(v.Until) && now.Sub(v.Updated) > time.Minute {
			delete(a.failures, k)
		}
	}
	if now.Before(failure.Until) || len(a.failures) >= 1024 {
		a.mu.Unlock()
		apiError(w, 429, errors.New("aguarde 60 segundos antes de tentar novamente"))
		return
	}
	a.mu.Unlock()
	password := r.Form.Get("pass")
	if len(password) > 128 {
		apiError(w, 400, errors.New("senha muito longa"))
		return
	}
	select {
	case a.authSlots <- struct{}{}:
		defer func() { <-a.authSlots }()
	default:
		apiError(w, 429, errors.New("tente novamente em instantes"))
		return
	}
	verified := a.Config()
	if !passwordMatches(verified, r.Form.Get("user"), password) {
		a.mu.Lock()
		failure = a.failures[ip]
		failure.Count++
		failure.Updated = now
		if failure.Count >= 5 {
			failure.Until = now.Add(time.Minute)
			failure.Count = 0
		}
		a.failures[ip] = failure
		a.mu.Unlock()
		apiError(w, 200, errors.New("usuário ou senha inválidos"))
		return
	}
	a.mu.Lock()
	delete(a.failures, ip)
	a.mu.Unlock()
	if err := a.newSession(w, r, verified.Password); err != nil {
		apiError(w, 500, err)
		return
	}
	ok(w)
}

func (a *App) settings() map[string]any {
	c := a.Config()
	return map[string]any{"platform": "linux", "upstreamMode": c.UpstreamMode, "dohUrl1": c.DoH1, "dohUrl2": c.DoH2, "upstream1": c.Upstream1, "upstream2": c.Upstream2, "blockMode": c.BlockMode, "cacheEnabled": c.Cache, "blockIPv6Ads": c.BlockIPv6, "retentionDays": c.Retention, "adminUser": c.AdminUser}
}

func diskSpace(path string) (uint64, uint64) {
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil {
		return 0, 0
	}
	return st.Blocks * uint64(st.Bsize), st.Bavail * uint64(st.Bsize)
}
func memoryInfo() (uint64, uint64) {
	raw, _ := os.ReadFile("/proc/meminfo")
	var total, available uint64
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		n, _ := strconv.ParseUint(fields[1], 10, 64)
		if fields[0] == "MemTotal:" {
			total = n * 1024
		} else if fields[0] == "MemAvailable:" {
			available = n * 1024
		}
	}
	return total, available
}

func (a *App) dashboard(ip string) map[string]any {
	c := a.Config()
	out := a.stats.Dashboard(c)
	active, left, mode := a.Protection()
	count, raw := a.HashStats()
	total, free := diskSpace(a.dir)
	memory, available := memoryInfo()
	name, _ := os.Hostname()
	for k, v := range map[string]any{"platform": "linux", "ip": ip, "hostname": name, "network": "Ethernet / rede Linux", "ssid": "Rede Linux", "rssi": 0, "protectionActive": active, "pauseRemainingSec": left, "protectionMode": mode, "totalHashes": count, "estRawBytes": raw, "syncRunning": a.SyncStatus().Running, "upstreamMode": c.UpstreamMode, "youtubeRestrict": c.YouTube, "safeSearch": c.SafeSearch, "bedtimeActive": bedtime(c, time.Now()), "uptimeSec": int(time.Since(a.started).Seconds()), "chipModel": "Linux " + runtime.GOARCH, "freeHeap": available, "totalHeap": memory, "fsTotal": total, "fsUsed": total - free, "cacheUsed": a.cache.Len(), "cacheMax": cacheCapacity, "dnsAddress": a.DNSAddress, "dnsPort": a.dnsPort()} {
		out[k] = v
	}
	return out
}
