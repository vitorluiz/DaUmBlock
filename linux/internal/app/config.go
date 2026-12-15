package app

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"
)

type List struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Enabled  bool   `json:"enabled"`
	Count    uint32 `json:"count"`
	HTTPCode int    `json:"httpCode"`
}
type Client struct {
	Name string `json:"name"`
	Icon int    `json:"icon"`
}
type Config struct {
	Version        int               `json:"version"`
	AdminUser      string            `json:"adminUser"`
	Salt           string            `json:"passwordSalt,omitempty"`
	Password       string            `json:"passwordHash,omitempty"`
	Protection     bool              `json:"protectionEnabled"`
	UpstreamMode   int               `json:"upstreamMode"`
	DoH1           string            `json:"dohUrl1"`
	DoH2           string            `json:"dohUrl2"`
	Upstream1      string            `json:"upstream1"`
	Upstream2      string            `json:"upstream2"`
	BlockMode      int               `json:"blockMode"`
	Cache          bool              `json:"cacheEnabled"`
	BlockIPv6      bool              `json:"blockIPv6Ads"`
	Retention      int               `json:"retentionDays"`
	UpdateMode     int               `json:"autoUpdateMode"`
	LastSync       int64             `json:"lastSyncEpoch"`
	NativeMask     uint32            `json:"nativeMask"`
	CategoriesMask uint32            `json:"categoriesMask"`
	AppsMask       uint32            `json:"appsMask"`
	YouTube        int               `json:"youtubeRestrict"`
	SafeSearch     bool              `json:"safeSearch"`
	Bedtime        bool              `json:"bedtimeEnabled"`
	BedStart       int               `json:"bedtimeStart"`
	BedEnd         int               `json:"bedtimeEnd"`
	Allow          []string          `json:"allow"`
	Deny           []string          `json:"deny"`
	Lists          []List            `json:"lists"`
	Clients        map[string]Client `json:"clients"`
}

func DefaultConfig() Config {
	return Config{Version: 1, Protection: true, DoH1: "https://dns.adguard-dns.com/dns-query", DoH2: "https://dns.quad9.net/dns-query", Upstream1: "1.1.1.1", Upstream2: "9.9.9.9", Cache: true, BlockIPv6: true, Retention: 7, BedStart: 22, BedEnd: 7, Allow: []string{}, Deny: []string{}, Clients: map[string]Client{}, Lists: []List{
		{Name: "URLHaus Malware", URL: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt", Enabled: true},
		{Name: "AdGuard DNS Filter", URL: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt", Enabled: true},
	}}
}

func (c Config) clone() Config {
	c.Allow = slices.Clone(c.Allow)
	c.Deny = slices.Clone(c.Deny)
	c.Lists = slices.Clone(c.Lists)
	m := make(map[string]Client, len(c.Clients))
	for k, v := range c.Clients {
		m[k] = v
	}
	c.Clients = m
	return c
}

func readConfig(path string) (Config, error) {
	c := DefaultConfig()
	if info, err := os.Stat(path); err == nil && info.Size() > 4<<20 {
		return c, errors.New("configuration exceeds size limit")
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if len(data) > 4<<20 {
		return c, errors.New("configuration exceeds size limit")
	}
	if err = json.Unmarshal(data, &c); err != nil {
		return c, err
	}
	if c.Version != 1 {
		return c, errors.New("unsupported configuration version")
	}
	if c.Clients == nil {
		c.Clients = map[string]Client{}
	}
	if len(c.Lists) > 16 || len(c.Allow) > 4096 || len(c.Deny) > 4096 || len(c.Clients) > 256 {
		return c, errors.New("configuration exceeds collection limits")
	}
	return c, nil
}

func atomicJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".config-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(data, '\n')); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func credentials(c *Config, user, password string) error {
	if len(user) < 3 || len(user) > 30 || len(password) < 8 || len(password) > 128 {
		return errors.New("usuário entre 3 e 30 caracteres; senha entre 8 e 128 caracteres")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, 600000, 32)
	if err != nil {
		return err
	}
	c.AdminUser = user
	c.Salt = hex.EncodeToString(salt)
	c.Password = hex.EncodeToString(key)
	return nil
}

func passwordMatches(c Config, user, password string) bool {
	salt, err := hex.DecodeString(c.Salt)
	if err != nil || len(salt) != 16 {
		return false
	}
	expected, err := hex.DecodeString(c.Password)
	if err != nil || len(expected) != 32 {
		return false
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, 600000, 32)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(key, expected) == 1 && subtle.ConstantTimeCompare([]byte(user), []byte(c.AdminUser)) == 1
}

type session struct {
	Expires    time.Time
	Credential string
}

// Derive credentials outside the configuration lock so DNS stays responsive
// during account changes on slower ARM boards.
func (a *App) setCredentials(user, password string, first bool) (string, error) {
	before := a.Config()
	if first && before.Password != "" {
		return "", errors.New("conta já criada")
	}
	after := before
	if err := credentials(&after, user, password); err != nil {
		return "", err
	}
	err := a.change(func(c *Config) error {
		if c.Password != before.Password {
			return errors.New("conta alterada; entre novamente")
		}
		c.AdminUser = after.AdminUser
		c.Salt = after.Salt
		c.Password = after.Password
		return nil
	})
	return after.Password, err
}
