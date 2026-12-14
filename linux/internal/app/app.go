package app

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/vitorluiz/DaUmBlock/linux/internal/hashstore"
)

//go:generate python3 ../../tools/generate_assets.py
//go:embed assets/*
var assets embed.FS

type catalog struct {
	Native       [][]string `json:"native"`
	Category     [][]string `json:"category"`
	App          [][]string `json:"app"`
	NativeURLs   []*string  `json:"nativeURLs"`
	CategoryURLs []*string  `json:"categoryURLs"`
}

type SyncStatus struct {
	Running  bool   `json:"running"`
	Done     bool   `json:"done"`
	HadError bool   `json:"hadError"`
	Phase    int    `json:"phase"`
	Current  int    `json:"currentListIdx"`
	Total    int    `json:"totalEnabledLists"`
	Hashes   uint32 `json:"hashesCollected"`
	Unique   uint32 `json:"uniqueHashes"`
	Message  string `json:"message"`
}

type App struct {
	DNSAddress     string
	dir            string
	mu             sync.RWMutex
	config         Config
	pauseUntil     time.Time
	storeMu        sync.RWMutex
	store          *hashstore.Store
	syncMu         sync.Mutex
	syncStatus     SyncStatus
	syncAgain      bool
	revision       uint64
	sessions       map[string]session
	failures       map[string]loginFailure
	authSlots      chan struct{}
	stats          *Statistics
	cache          *Cache
	builtins       catalog
	started        time.Time
	DownloadClient *http.Client
	upstream       Upstream
	bg             sync.WaitGroup
}

func New(dir string) (*App, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	c, err := readConfig(filepath.Join(dir, "config.json"))
	if err != nil {
		return nil, err
	}
	a := &App{DNSAddress: "127.0.0.1:5353", dir: dir, config: c, sessions: map[string]session{}, failures: map[string]loginFailure{}, authSlots: make(chan struct{}, 2), cache: NewCache(), started: time.Now(), stats: NewStatistics()}
	data, err := assets.ReadFile("assets/builtins.json")
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(data, &a.builtins); err != nil {
		return nil, err
	}
	a.stats.Load(filepath.Join(dir, "stats.json"), c.Retention)
	if s, e := hashstore.Open(filepath.Join(dir, "lists")); e == nil {
		a.store = s
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, fmt.Errorf("load hash store: %w", e)
	}
	a.upstream = &NetworkUpstream{}
	return a, nil
}

func (a *App) Config() Config { a.mu.RLock(); defer a.mu.RUnlock(); return a.config }

func (a *App) change(fn func(*Config) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.config.clone()
	if err := fn(&c); err != nil {
		return err
	}
	if err := atomicJSON(filepath.Join(a.dir, "config.json"), c); err != nil {
		return err
	}
	a.config = c
	a.revision++
	a.cache.Clear()
	return nil
}

func (a *App) Protection() (bool, int, string) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.config.Protection {
		return false, 0, "off"
	}
	left := int(time.Until(a.pauseUntil).Seconds())
	if left > 0 {
		mode := "pause5"
		if left > 300 {
			mode = "pause30"
		}
		return false, left, mode
	}
	return true, 0, "on"
}

func suffixMatch(domain string, list []string) bool {
	for _, rule := range list {
		if domain == rule || len(domain) > len(rule) && domain[len(domain)-len(rule)-1] == '.' && domain[len(domain)-len(rule):] == rule {
			return true
		}
	}
	return false
}

func bedtime(c Config, now time.Time) bool {
	if !c.Bedtime || c.BedStart == c.BedEnd {
		return false
	}
	h := now.Hour()
	if c.BedStart < c.BedEnd {
		return h >= c.BedStart && h < c.BedEnd
	}
	return h >= c.BedStart || h < c.BedEnd
}

func (a *App) classify(domain string, c Config) int {
	if suffixMatch(domain, c.Allow) {
		return 4
	}
	if suffixMatch(domain, c.Deny) {
		return 2
	}
	for _, group := range []struct {
		mask   uint32
		items  [][]string
		status int
	}{{c.CategoriesMask, a.builtins.Category, 7}, {c.AppsMask, a.builtins.App, 3}, {c.NativeMask, a.builtins.Native, 6}} {
		for bit, domains := range group.items {
			if group.mask&(1<<bit) != 0 && suffixMatch(domain, domains) {
				return group.status
			}
		}
	}
	if bedtime(c, time.Now()) {
		for _, bit := range []int{0, 1, 2, 4, 6, 7, 8, 12, 13, 14, 15, 16, 17, 18, 19} {
			if suffixMatch(domain, a.builtins.App[bit]) {
				return 9
			}
		}
	}
	a.storeMu.RLock()
	defer a.storeMu.RUnlock()
	if a.store != nil && a.store.Contains(domain) {
		return 1
	}
	return 0
}

func blocked(status int) bool {
	return status == 1 || status == 2 || status == 3 || status == 6 || status == 7 || status == 9
}

func (a *App) HashStats() (uint32, uint32) {
	a.storeMu.RLock()
	defer a.storeMu.RUnlock()
	if a.store == nil {
		return 0, 0
	}
	return a.store.Count, a.store.RawBytes
}

func (a *App) StartSync(ctx context.Context) bool {
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	if a.syncStatus.Running {
		a.syncAgain = true
		return false
	}
	a.syncStatus = SyncStatus{Running: true, Phase: 1, Message: "Baixando e convertendo listas em hashes..."}
	a.bg.Add(1)
	go func() { defer a.bg.Done(); a.runSync(ctx) }()
	return true
}

func (a *App) SyncStatus() SyncStatus { a.syncMu.Lock(); defer a.syncMu.Unlock(); return a.syncStatus }

func (a *App) runSync(ctx context.Context) {
	for {
		err := a.syncOnce(ctx)
		a.syncMu.Lock()
		a.syncStatus.Running = false
		a.syncStatus.Done = true
		a.syncStatus.HadError = err != nil
		a.syncStatus.Phase = 4
		if err != nil {
			a.syncStatus.Message = "Atualização falhou; índice anterior preservado: " + err.Error()
		} else {
			a.syncStatus.Message = "Listas atualizadas e índice publicado."
		}
		again := a.syncAgain && ctx.Err() == nil
		a.syncAgain = false
		if again {
			a.syncStatus = SyncStatus{Running: true, Phase: 1, Message: "Aplicando alterações nas listas..."}
		}
		a.syncMu.Unlock()
		if !again {
			return
		}
	}
}

func (a *App) syncOnce(ctx context.Context) error {
	a.mu.RLock()
	c, rev := a.config, a.revision
	a.mu.RUnlock()
	sources := make([]List, 0, 24)
	for _, l := range c.Lists {
		if l.Enabled {
			sources = append(sources, l)
		}
	}
	for _, group := range []struct {
		mask uint32
		urls []*string
	}{{c.NativeMask, a.builtins.NativeURLs}, {c.CategoriesMask, a.builtins.CategoryURLs}} {
		for i, u := range group.urls {
			if u != nil && group.mask&(1<<i) != 0 {
				sources = append(sources, List{Name: "Filtro integrado", URL: *u, Enabled: true})
			}
		}
	}
	a.syncMu.Lock()
	a.syncStatus.Total = len(sources)
	a.syncMu.Unlock()
	b, err := hashstore.NewBuilder(filepath.Join(a.dir, "lists"))
	if err != nil {
		return err
	}
	defer b.Close()
	counts := map[string]uint32{}
	client := a.DownloadClient
	if client == nil {
		client = secureHTTPClient(c.Upstream1, 120*time.Second)
	}
	for i, source := range sources {
		if err := ctx.Err(); err != nil {
			return err
		}
		a.syncMu.Lock()
		a.syncStatus.Current = i + 1
		a.syncMu.Unlock()
		if err = publicURL(source.URL); err != nil {
			return errors.New("URL de lista inválida")
		}
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
		if e != nil {
			return e
		}
		req.Header.Set("User-Agent", "DaUmBlock-Linux/1")
		resp, e := client.Do(req)
		if e != nil {
			return errors.New("falha ao baixar " + source.Name)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return fmt.Errorf("lista %s: HTTP %d", source.Name, resp.StatusCode)
		}
		n, e := b.Add(resp.Body)
		resp.Body.Close()
		if e != nil {
			return e
		}
		if n == 0 {
			return errors.New("lista sem domínios válidos: " + source.Name)
		}
		counts[source.URL] = n
		a.syncMu.Lock()
		a.syncStatus.Hashes += n
		a.syncMu.Unlock()
	}
	// Hold the configuration lock across publication: disabled/deleted lists cannot
	// reappear because an older background update finished after a UI mutation.
	a.mu.Lock()
	if rev != a.revision {
		a.mu.Unlock()
		a.syncMu.Lock()
		a.syncAgain = true
		a.syncMu.Unlock()
		return errors.New("configuração alterada; reconstruindo")
	}
	count, err := b.Publish(len(sources) == 0)
	if err != nil {
		a.mu.Unlock()
		return err
	}
	s, err := hashstore.Open(filepath.Join(a.dir, "lists"))
	if err != nil {
		a.mu.Unlock()
		return err
	}
	a.storeMu.Lock()
	old := a.store
	a.store = s
	if old != nil {
		old.Close()
	}
	a.storeMu.Unlock()
	c = c.clone()
	for i := range c.Lists {
		c.Lists[i].Count = counts[c.Lists[i].URL]
		c.Lists[i].HTTPCode = 0
		if c.Lists[i].Enabled {
			c.Lists[i].HTTPCode = 200
		}
	}
	c.LastSync = time.Now().Unix()
	err = atomicJSON(filepath.Join(a.dir, "config.json"), c)
	if err == nil {
		a.config = c
	}
	a.mu.Unlock()
	if err != nil {
		return err
	}
	a.cache.Clear()
	a.syncMu.Lock()
	a.syncStatus.Unique = count
	a.syncMu.Unlock()
	if err = hashstore.Prune(filepath.Join(a.dir, "lists")); err != nil {
		log.Printf("generation cleanup: %v", err)
	}
	return nil
}

func (a *App) Maintenance(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	lastSave := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c := a.Config()
			a.stats.Prune(c.Retention)
			if time.Since(lastSave) >= 5*time.Minute {
				if err := a.stats.Save(filepath.Join(a.dir, "stats.json")); err != nil {
					log.Printf("statistics save: %v", err)
				}
				lastSave = time.Now()
			}
			interval := time.Duration(0)
			if c.UpdateMode == 1 {
				interval = 24 * time.Hour
			} else if c.UpdateMode == 2 {
				interval = 7 * 24 * time.Hour
			}
			if interval > 0 && time.Since(time.Unix(c.LastSync, 0)) >= interval && !a.SyncStatus().Running {
				a.StartSync(ctx)
			}
		}
	}
}

func (a *App) Close() error {
	a.bg.Wait()
	a.storeMu.Lock()
	defer a.storeMu.Unlock()
	if a.store != nil {
		a.store.Close()
	}
	return a.stats.Save(filepath.Join(a.dir, "stats.json"))
}

// Import is also useful before running the web service or in offline deployments.
func Import(dir string, readers []io.Reader) (uint32, error) {
	b, err := hashstore.NewBuilder(filepath.Join(dir, "lists"))
	if err != nil {
		return 0, err
	}
	defer b.Close()
	for _, reader := range readers {
		if _, err = b.Add(reader); err != nil {
			return 0, err
		}
	}
	return b.Publish(false)
}
