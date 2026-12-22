package sysconf

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// Interface metrics set by FixMetrics (spec 8): the primary source wins every
// tie, the others stay usable. The TUN adapter uses 5, below both.
const (
	PrimaryMetric uint32 = 10
	OtherMetric   uint32 = 100
)

const (
	restoreVersion = 1
	// maxRestoreSize bounds restore.json; a real file holds at most a few
	// entries.
	maxRestoreSize = 64 << 10
	minMetric      = 1
	maxMetric      = 9999
)

// errUnsafeRestoreFile marks a restore.json that is refused because it could
// have been planted (spec 11): a link, a reparse point or a file with an
// untrusted owner.
var errUnsafeRestoreFile = errors.New("unsafe restore file")

// metricEntry is the original IPv4 metric of one interface, as saved in
// restore.json before FixMetrics changed it.
type metricEntry struct {
	LUID      uint64 `json:"luid"`
	GUID      string `json:"guid"`
	Metric    uint32 `json:"metric"`
	Automatic bool   `json:"automatic"`
}

type restoreFile struct {
	Version    int           `json:"version"`
	Interfaces []metricEntry `json:"interfaces"`
}

// valid reports whether an entry read from disk may be applied: a non-zero
// LUID, a well-formed GUID (spec 11 accepts only known GUIDs, and FixMetrics
// always saves one), and a metric in 1..9999 unless the entry only restores
// the automatic metric (its value is then not applied).
func (e metricEntry) valid() bool {
	if e.LUID == 0 || model.NormalizeLinkID(e.GUID) == "" {
		return false
	}
	if e.Automatic {
		return true
	}
	return e.Metric >= minMetric && e.Metric <= maxMetric
}

// readRestore reads restore.json. A missing file is not an error
// (exists=false). Anything that is not a small regular file holding a
// version 1 document is rejected, and so is a file openRestoreFile refuses
// (links, reparse points, untrusted owner; spec 11).
func readRestore(path string) (entries []metricEntry, exists bool, err error) {
	f, err := openRestoreFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, fmt.Errorf("sysconf: restore file: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRestoreSize+1))
	if err != nil {
		return nil, true, fmt.Errorf("sysconf: restore file: %w", err)
	}
	if len(b) > maxRestoreSize {
		return nil, true, fmt.Errorf("sysconf: restore file %s is larger than %d bytes", path, maxRestoreSize)
	}
	var rf restoreFile
	if err := json.Unmarshal(b, &rf); err != nil {
		return nil, true, fmt.Errorf("sysconf: restore file: %w", err)
	}
	if rf.Version != restoreVersion {
		return nil, true, fmt.Errorf("sysconf: restore file: unsupported version %d", rf.Version)
	}
	return rf.Interfaces, true, nil
}

// writeRestore replaces restore.json atomically: a new temporary file in the
// same directory (createRestoreTemp) is written, synced and renamed over the
// target. The directory must exist (the service secures it, spec 11).
func writeRestore(path string, entries []metricEntry) error {
	b, err := json.MarshalIndent(restoreFile{Version: restoreVersion, Interfaces: entries}, "", "  ")
	if err != nil {
		return fmt.Errorf("sysconf: encode restore file: %w", err)
	}
	tmp, err := createRestoreTemp(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("sysconf: write restore file: %w", err)
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(b); err != nil {
		return fmt.Errorf("sysconf: write restore file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sysconf: write restore file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("sysconf: write restore file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("sysconf: write restore file: %w", err)
	}
	ok = true
	return nil
}

// removeFile deletes path; a file that is already gone is not an error.
func removeFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// sharesMetric reports whether any value occurs twice.
func sharesMetric(metrics []uint32) bool {
	seen := make(map[uint32]bool, len(metrics))
	for _, m := range metrics {
		if seen[m] {
			return true
		}
		seen[m] = true
	}
	return false
}

// uniqueLUIDs returns the non-zero LUIDs of in, first occurrence kept.
func uniqueLUIDs(in []uint64) []uint64 {
	out := make([]uint64, 0, len(in))
	seen := make(map[uint64]bool, len(in))
	for _, l := range in {
		if l == 0 || seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, l)
	}
	return out
}
