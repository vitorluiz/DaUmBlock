package hashstore

import (
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestFNVKnownVectors(t *testing.T) {
	for input, want := range map[string]uint64{"": 0xcbf29ce484222325, "a": 0xaf63dc4c8601ec8c, "hello": 0xa430d84680aabd0b, "foobar": 0x85944171f73967e8} {
		if got := Hash(input); got != want {
			t.Errorf("%q: %x != %x", input, got, want)
		}
	}
}

func TestESP32Conformance(t *testing.T) {
	data, err := os.ReadFile("../../testdata/esp32_hash_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Domain string    `json:"domain"`
		Hash   uint64    `json:"hash"`
		Bits   [3]uint64 `json:"bits"`
	}
	if err = json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors {
		if Hash(v.Domain) != v.Hash || positions(v.Hash) != v.Bits {
			t.Fatalf("ESP32 hash/Bloom mismatch for %s", v.Domain)
		}
	}
}

func TestDomainFormats(t *testing.T) {
	cases := map[string][]string{"# comment": nil, "! metadata": nil, "[Adblock Plus 2.0]": nil, "@@||allowed.example^": nil, "||ads.example^$third-party": nil, "||ads.example/path^": nil, "https://ads.example": nil, "ads.example/path": nil, "0.0.0.0 Ads.Example. other.example # note": {"ads.example", "other.example"}, "::1 tracker.example": {"tracker.example"}, "*.ads.example": {"ads.example"}, "||ADS.example^": {"ads.example"}, "0.0.0.0": nil, "a..example": nil, strings.Repeat("x", 64) + ".example": nil, "localhost.localdomain": nil}
	for input, want := range cases {
		if got := Domains(input); !slices.Equal(got, want) {
			t.Errorf("%q: got %v, want %v", input, got, want)
		}
	}
}

func build(t *testing.T, root, source string) {
	t.Helper()
	b, err := NewBuilder(root)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err = b.Add(strings.NewReader(source)); err != nil {
		t.Fatal(err)
	}
	if _, err = b.Publish(false); err != nil {
		t.Fatal(err)
	}
}

func TestBuildReloadAndAtomicReplacement(t *testing.T) {
	root := t.TempDir()
	build(t, root, "ads.example\nADS.example\ntracker.example\n")
	old, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if old.Count != 2 || !old.Contains("sub.ads.example") || old.Contains("notads.example") {
		t.Fatal("incorrect suffix/duplicate behavior")
	}
	current, _ := os.Readlink(filepath.Join(root, "current"))
	b, err := NewBuilder(root)
	if err != nil {
		t.Fatal(err)
	}
	b.Add(strings.NewReader("# empty input\n"))
	if _, err = b.Publish(false); err == nil {
		t.Fatal("empty update published")
	}
	b.Close()
	after, _ := os.Readlink(filepath.Join(root, "current"))
	if current != after {
		t.Fatal("failed update changed current generation")
	}
	build(t, root, "new.example\n")
	newer, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer newer.Close()
	if !newer.Contains("new.example") || newer.Contains("ads.example") || !old.Contains("ads.example") {
		t.Fatal("snapshot mixed generations")
	}
	build(t, root, "third.example\n")
	if err = Prune(root); err != nil {
		t.Fatal(err)
	}
	if !old.Contains("ads.example") {
		t.Fatal("pruning invalidated mmap snapshot")
	}
	entries, _ := os.ReadDir(root)
	n := 0
	for _, e := range entries {
		if e.IsDir() {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("expected current + previous generation, got %d", n)
	}
}

func TestLegacyESP32Files(t *testing.T) {
	root := t.TempDir()
	values := []uint64{Hash("ads.example"), Hash("tracker.example"), Hash("example.org")}
	slices.Sort(values)
	raw := make([]byte, 8*len(values))
	index := make([]byte, IndexBytes)
	binary.LittleEndian.PutUint32(index, Magic)
	binary.LittleEndian.PutUint32(index[4:], uint32(len(values)))
	for i, h := range values {
		binary.LittleEndian.PutUint64(raw[i*8:], h)
	}
	for bucket := 0; bucket <= Buckets; bucket++ {
		at := 0
		for at < len(values) && values[at]>>59 < uint64(bucket) {
			at++
		}
		binary.LittleEndian.PutUint32(index[12+bucket*4:], uint32(at))
	}
	os.WriteFile(filepath.Join(root, "blocklist.bin"), raw, 0600)
	os.WriteFile(filepath.Join(root, "blocklist.idx"), index, 0600)
	s, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, name := range []string{"ads.example", "tracker.example", "example.org"} {
		if !s.Contains(name) {
			t.Fatal(name)
		}
	}
}

func TestCorruptIndexesRejected(t *testing.T) {
	for _, kind := range []string{"magic", "length", "count", "offset", "bucket", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			build(t, root, "ads.example\ntracker.example\n")
			dir, _ := filepath.EvalSymlinks(filepath.Join(root, "current"))
			idxPath := filepath.Join(dir, "blocklist.idx")
			dataPath := filepath.Join(dir, "blocklist.bin")
			idx, _ := os.ReadFile(idxPath)
			raw, _ := os.ReadFile(dataPath)
			switch kind {
			case "magic":
				idx[0] ^= 0xff
			case "length":
				idx = idx[:len(idx)-1]
			case "count":
				binary.LittleEndian.PutUint32(idx[4:], MaxEntries+1)
			case "offset":
				binary.LittleEndian.PutUint32(idx[16:], 100)
			case "bucket":
				raw[7] ^= 0x80
			case "duplicate":
				copy(raw[8:], raw[:8])
			}
			os.WriteFile(idxPath, idx, 0600)
			os.WriteFile(dataPath, raw, 0600)
			if s, err := Open(root); err == nil {
				s.Close()
				t.Fatal("corrupt store accepted")
			}
		})
	}
}

func TestWriterLockAndConcurrentReads(t *testing.T) {
	root := t.TempDir()
	b, err := NewBuilder(root)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := NewBuilder(root); err == nil {
		second.Close()
		t.Fatal("concurrent writer accepted")
	}
	b.Close()
	build(t, root, "ads.example\n")
	s, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if !s.Contains("child.ads.example") {
					t.Error("lookup failed")
				}
			}
		}()
	}
	wg.Wait()
}
