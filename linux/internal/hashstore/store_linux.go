// Package hashstore reads the ESP32's little-endian 64-bit hash format.
package hashstore

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
)

const (
	Buckets    = 32
	BloomBytes = 16384
	Magic      = 0x48415348
	IndexBytes = 12 + (Buckets+1)*4
	MaxEntries = 1_000_000
)

func Hash(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

func mix(x uint64) uint64 {
	x += 0x9E3779B97F4A7C15
	x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9
	x = (x ^ (x >> 27)) * 0x94D049BB133111EB
	return x ^ (x >> 31)
}

func Normalize(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if len(s) < 3 || len(s) > 253 || !strings.Contains(s, ".") {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", false
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", false
			}
		}
	}
	return s, s != "localhost.localdomain"
}

// Domains accepts domain lists, blocking hosts entries, and simple ||domain^ rules.
// Unsupported exceptions, options and URL/regex rules are never broadened.
func Domains(line string) []string {
	line = strings.TrimSpace(strings.TrimPrefix(line, "\ufeff"))
	if line == "" || strings.ContainsAny(line[:1], "#![@/") {
		return nil
	}
	line, _, _ = strings.Cut(line, "#")
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil
	}
	first := fields[0]
	if first == "0.0.0.0" || first == "127.0.0.1" || first == "::" || first == "::1" {
		fields = fields[1:]
	} else {
		if len(fields) != 1 {
			return nil
		}
		if strings.HasPrefix(first, "||") {
			if !strings.HasSuffix(first, "^") {
				return nil
			}
			first = strings.TrimSuffix(first[2:], "^")
		}
		fields = []string{strings.TrimPrefix(first, "*.")}
	}
	var domains []string
	for _, field := range fields {
		if s, ok := Normalize(field); ok {
			domains = append(domains, s)
		}
	}
	return domains
}

type Store struct {
	mu              sync.RWMutex
	data            []byte
	bloom           [BloomBytes]byte
	offsets         [Buckets + 1]uint32
	Count, RawBytes uint32
}

// Open snapshots one generation: an atomic current symlink switch cannot mix files.
// A directory containing the original ESP32 pair can also be opened directly.
func Open(root string) (*Store, error) {
	dir := root
	if _, err := os.Lstat(filepath.Join(root, "current")); err == nil {
		var e error
		dir, e = filepath.EvalSymlinks(filepath.Join(root, "current"))
		if e != nil {
			return nil, e
		}
	}
	idx, err := os.ReadFile(filepath.Join(dir, "blocklist.idx"))
	if err != nil {
		return nil, err
	}
	if len(idx) != IndexBytes || binary.LittleEndian.Uint32(idx) != Magic {
		return nil, errors.New("invalid hash index")
	}
	s := &Store{Count: binary.LittleEndian.Uint32(idx[4:]), RawBytes: binary.LittleEndian.Uint32(idx[8:])}
	if s.Count > MaxEntries {
		return nil, errors.New("hash store exceeds entry limit")
	}
	for i := range s.offsets {
		s.offsets[i] = binary.LittleEndian.Uint32(idx[12+i*4:])
	}
	if s.offsets[0] != 0 || s.offsets[Buckets] != s.Count {
		return nil, errors.New("invalid bucket bounds")
	}
	f, err := os.Open(filepath.Join(dir, "blocklist.bin"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if stat.Size() != int64(s.Count)*8 {
		return nil, errors.New("hash data size mismatch")
	}
	if s.Count > 0 {
		s.data, err = syscall.Mmap(int(f.Fd()), 0, int(stat.Size()), syscall.PROT_READ, syscall.MAP_SHARED)
		if err != nil {
			return nil, err
		}
	}
	for b := 0; b < Buckets; b++ {
		lo, hi := s.offsets[b], s.offsets[b+1]
		if lo > hi || hi > s.Count {
			s.Close()
			return nil, errors.New("invalid bucket offsets")
		}
		var previous uint64
		for i := lo; i < hi; i++ {
			h := s.at(i)
			if int(h>>59) != b || i > lo && h <= previous {
				s.Close()
				return nil, errors.New("unsorted or misplaced hash")
			}
			previous = h
			for _, bit := range positions(h) {
				s.bloom[bit>>3] |= 1 << (bit & 7)
			}
		}
	}
	return s, nil
}

func positions(h uint64) [3]uint64 {
	m := mix(h)
	return [3]uint64{h & (BloomBytes*8 - 1), m & (BloomBytes*8 - 1), mix(m) & (BloomBytes*8 - 1)}
}
func (s *Store) at(i uint32) uint64 { return binary.LittleEndian.Uint64(s.data[int(i)*8:]) }

func (s *Store) ContainsHash(h uint64) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.data == nil {
		return false
	}
	for _, bit := range positions(h) {
		if s.bloom[bit>>3]&(1<<(bit&7)) == 0 {
			return false
		}
	}
	b := h >> 59
	lo, hi := s.offsets[b], s.offsets[b+1]
	for lo < hi {
		mid := lo + (hi-lo)/2
		v := s.at(mid)
		if v < h {
			lo = mid + 1
		} else if v > h {
			hi = mid
		} else {
			return true
		}
	}
	return false
}

func (s *Store) Contains(domain string) bool {
	for {
		if s.ContainsHash(Hash(domain)) {
			return true
		}
		_, tail, ok := strings.Cut(domain, ".")
		if !ok || !strings.Contains(tail, ".") {
			return false
		}
		domain = tail
	}
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data == nil {
		return nil
	}
	err := syscall.Munmap(s.data)
	s.data = nil
	return err
}

// Builder streams into bounded disk buckets, sorting only one bucket at a time.
type Builder struct {
	root, dir    string
	lock         *os.File
	files        [Buckets]*os.File
	writers      [Buckets]*bufio.Writer
	entries, raw uint32
	published    bool
}

func NewBuilder(root string) (*Builder, error) {
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(root, ".build.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("another list update is running")
	}
	dir, err := os.MkdirTemp(root, "generation-")
	if err != nil {
		lock.Close()
		return nil, err
	}
	return &Builder{root: root, dir: dir, lock: lock}, nil
}

func (b *Builder) Add(reader io.Reader) (uint32, error) {
	scanner := bufio.NewScanner(io.LimitReader(reader, (64<<20)+1))
	scanner.Buffer(make([]byte, 4096), 4096)
	var accepted, bytes uint32
	for scanner.Scan() {
		bytes += uint32(len(scanner.Bytes()) + 1)
		if bytes > 64<<20 {
			return accepted, errors.New("list exceeds 64 MiB")
		}
		for _, domain := range Domains(scanner.Text()) {
			if b.entries >= MaxEntries {
				return accepted, errors.New("list entry limit reached; previous store preserved")
			}
			h := Hash(domain)
			bucket := int(h >> 59)
			if b.files[bucket] == nil {
				f, err := os.OpenFile(filepath.Join(b.dir, fmt.Sprintf("bucket-%02d", bucket)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if err != nil {
					return accepted, err
				}
				b.files[bucket] = f
				b.writers[bucket] = bufio.NewWriterSize(f, 4096)
			}
			var raw [8]byte
			binary.LittleEndian.PutUint64(raw[:], h)
			if _, err := b.writers[bucket].Write(raw[:]); err != nil {
				return accepted, err
			}
			b.entries++
			b.raw += uint32(len(domain) + 1)
			accepted++
		}
	}
	return accepted, scanner.Err()
}

func (b *Builder) Publish(allowEmpty bool) (uint32, error) {
	if b.entries == 0 && !allowEmpty {
		return 0, errors.New("no valid domains; previous store preserved")
	}
	out, err := os.OpenFile(filepath.Join(b.dir, "blocklist.bin"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return 0, err
	}
	defer out.Close()
	w := bufio.NewWriter(out)
	var offsets [Buckets + 1]uint32
	var count uint32
	for bucket := 0; bucket < Buckets; bucket++ {
		offsets[bucket] = count
		if b.files[bucket] == nil {
			continue
		}
		if err = b.writers[bucket].Flush(); err != nil {
			return 0, err
		}
		if err = b.files[bucket].Close(); err != nil {
			return 0, err
		}
		b.files[bucket] = nil
		path := filepath.Join(b.dir, fmt.Sprintf("bucket-%02d", bucket))
		raw, e := os.ReadFile(path)
		if e != nil {
			return 0, e
		}
		hashes := make([]uint64, len(raw)/8)
		for i := range hashes {
			hashes[i] = binary.LittleEndian.Uint64(raw[i*8:])
		}
		slices.Sort(hashes)
		var previous uint64
		for i, h := range hashes {
			if i > 0 && h == previous {
				continue
			}
			previous = h
			var bytes [8]byte
			binary.LittleEndian.PutUint64(bytes[:], h)
			if _, e = w.Write(bytes[:]); e != nil {
				return 0, e
			}
			count++
		}
		if err = os.Remove(path); err != nil {
			return 0, err
		}
	}
	offsets[Buckets] = count
	if err = w.Flush(); err != nil {
		return 0, err
	}
	if err = out.Sync(); err != nil {
		return 0, err
	}
	if err = out.Close(); err != nil {
		return 0, err
	}
	index := make([]byte, IndexBytes)
	binary.LittleEndian.PutUint32(index, Magic)
	binary.LittleEndian.PutUint32(index[4:], count)
	binary.LittleEndian.PutUint32(index[8:], b.raw)
	for i, offset := range offsets {
		binary.LittleEndian.PutUint32(index[12+i*4:], offset)
	}
	idx, err := os.OpenFile(filepath.Join(b.dir, "blocklist.idx"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return 0, err
	}
	_, err = idx.Write(index)
	if err == nil {
		err = idx.Sync()
	}
	closeErr := idx.Close()
	if err != nil {
		return 0, err
	}
	if closeErr != nil {
		return 0, closeErr
	}
	if err = syncDirectory(b.dir); err != nil {
		return 0, err
	}
	link := filepath.Join(b.root, ".current-"+filepath.Base(b.dir))
	if err = os.Symlink(filepath.Base(b.dir), link); err != nil {
		return 0, err
	}
	defer os.Remove(link)
	if err = os.Rename(link, filepath.Join(b.root, "current")); err != nil {
		return 0, err
	}
	b.published = true
	if err = syncDirectory(b.root); err != nil {
		return count, err
	}
	return count, nil
}

func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func (b *Builder) Close() {
	for _, f := range b.files {
		if f != nil {
			f.Close()
		}
	}
	if !b.published {
		os.RemoveAll(b.dir)
	}
	if b.lock != nil {
		b.lock.Close()
		b.lock = nil
	}
}

// Prune is called after publication; open mmap snapshots survive unlinking old files.
func Prune(root string) error {
	current, err := filepath.EvalSymlinks(filepath.Join(root, "current"))
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	var old []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "generation-") {
			path := filepath.Join(root, e.Name())
			if path != current {
				old = append(old, path)
			}
		}
	}
	slices.SortFunc(old, func(a, b string) int {
		ai, ea := os.Stat(a)
		bi, eb := os.Stat(b)
		if ea != nil || eb != nil {
			return strings.Compare(a, b)
		}
		return bi.ModTime().Compare(ai.ModTime())
	})
	for _, path := range old[min(1, len(old)):] {
		if err := os.RemoveAll(path); err != nil {
			return err
		}
	}
	return nil
}
