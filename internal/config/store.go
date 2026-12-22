package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ErrUnsafeFile is returned by Load when the config file is a reparse point
// (symlink, junction), has more than one hard link or, on Windows, has an
// untrusted owner (spec 11).
var ErrUnsafeFile = errors.New("config file is unsafe")

// utf8BOM is what editors and Windows PowerShell 5.1 put before UTF-8 text.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// maxFileSize bounds how much of config.json Load reads.
const maxFileSize = 1 << 20

// Store reads and writes one config file. All methods are safe for concurrent
// use; Update is atomic with respect to other calls on the same Store.
type Store struct {
	path string
	mu   sync.Mutex
}

// NewStore returns a store for the config file at path. Nothing is read or
// created until the first call.
func NewStore(path string) *Store {
	return &Store{path: path}
}

// Path returns the config file location.
func (s *Store) Path() string { return s.path }

// Load reads the config file. A missing file yields Default() and no error; a
// file that is not valid JSON is an error. Fields absent from the file keep
// their default values. The result is normalized but not validated.
func (s *Store) Load() (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

// Save normalizes and validates c, then replaces the config file atomically:
// the data goes to a new temporary file in the same directory, which is
// synced, closed and renamed over the target. The directory is created when
// missing.
func (s *Store) Save(c Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.Normalize()
	if err := c.Validate(); err != nil {
		return err
	}
	return s.write(c)
}

// Update loads the config, lets fn modify it and saves the result, all under
// the store lock. It returns the saved (normalized) config. When fn fails its
// error is returned unchanged and nothing is written.
func (s *Store) Update(fn func(*Config) error) (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.load()
	if err != nil {
		return Config{}, err
	}
	if err := fn(&c); err != nil {
		return Config{}, err
	}
	c.Normalize()
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	if err := s.write(c); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (s *Store) load() (Config, error) {
	data, err := readConfigFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("config: read %s: %w", s.path, err)
	}
	c := Default()
	// A file written before appsSeeded existed has no such key: it must read
	// as not seeded, so the stable-app defaults are added once.
	c.AppsSeeded = false
	if err := json.Unmarshal(bytes.TrimPrefix(data, utf8BOM), &c); err != nil {
		return Config{}, fmt.Errorf("config: parse %s: %w", s.path, err)
	}
	c.Normalize()
	return c, nil
}

// readAllLimited reads r up to maxFileSize bytes and fails when there is more.
func readAllLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, fmt.Errorf("file larger than %d bytes", maxFileSize)
	}
	return data, nil
}

func (s *Store) write(c Config) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("config: encode: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("config: create directory: %w", err)
	}
	// CreateTemp opens with O_EXCL (CREATE_NEW on Windows).
	f, err := os.CreateTemp(dir, ".config-*.tmp")
	if err != nil {
		return fmt.Errorf("config: create temp file: %w", err)
	}
	tmp := f.Name()
	committed := false
	defer func() {
		if !committed {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("config: write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("config: sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("config: close temp file: %w", err)
	}
	if err := renameRetry(tmp, s.path); err != nil {
		return fmt.Errorf("config: replace %s: %w", s.path, err)
	}
	committed = true
	return nil
}

// renameRetry renames, retrying briefly: on Windows a scanner or indexer that
// holds the target open makes the replace fail for a few milliseconds.
func renameRetry(from, to string) error {
	var err error
	for attempt := range 5 {
		if err = os.Rename(from, to); err == nil {
			return nil
		}
		time.Sleep(time.Duration(attempt+1) * 20 * time.Millisecond)
	}
	return err
}
