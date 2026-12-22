package sysconf

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// ifMetric is the IPv4 metric state of one interface.
type ifMetric struct {
	GUID      string // "{XXXXXXXX-...}", upper case
	Metric    uint32
	Automatic bool
}

// getIfMetric and setIfMetric are variables so tests can replace them with
// an in-memory table instead of touching real interfaces.
var (
	getIfMetric = func(luid uint64) (ifMetric, error) {
		row, err := winipcfg.LUID(luid).IPInterface(windows.AF_INET)
		if err != nil {
			return ifMetric{}, err
		}
		guid, err := winipcfg.LUID(luid).GUID()
		if err != nil {
			return ifMetric{}, err
		}
		return ifMetric{
			GUID:      strings.ToUpper(guid.String()),
			Metric:    row.Metric,
			Automatic: row.UseAutomaticMetric,
		}, nil
	}
	setIfMetric = func(luid uint64, metric uint32, automatic bool) error {
		row, err := winipcfg.LUID(luid).IPInterface(windows.AF_INET)
		if err != nil {
			return err
		}
		row.UseAutomaticMetric = automatic
		if !automatic {
			row.Metric = metric
		}
		return row.Set()
	}
)

// interfaceGone reports whether err from getIfMetric means that the interface
// (or its IPv4 binding) does not exist, as opposed to a failed read.
// GetIpInterfaceEntry returns ERROR_FILE_NOT_FOUND for an unknown LUID and
// ERROR_NOT_FOUND when the interface has no IPv4.
func interfaceGone(err error) bool {
	return errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_NOT_FOUND)
}

// metricsMu serializes FixMetrics and RestoreMetrics so concurrent callers
// never interleave reads and writes of restore.json.
var metricsMu sync.Mutex

// EqualMetrics reports whether two or more of these interfaces share the IPv4
// interface metric. Duplicate and unreadable LUIDs are ignored.
func EqualMetrics(luids []uint64) bool {
	var metrics []uint32
	for _, l := range uniqueLUIDs(luids) {
		m, err := getIfMetric(l)
		if err != nil {
			continue
		}
		metrics = append(metrics, m.Metric)
	}
	return sharesMetric(metrics)
}

// FixMetrics saves the original metric and automatic flag of every given LUID
// to restorePath, then sets primary to PrimaryMetric (10) and the others to
// OtherMetric (100), IPv4 only, with the automatic metric off.
//
// Saved originals are never overwritten: when restorePath already exists, only
// interfaces it does not list yet (by LUID and GUID) are added, so a repeated
// fix keeps the values from before the first one; an entry whose LUID now
// belongs to another adapter is replaced, as it can never be restored. Nothing
// is changed when an interface cannot be read or restorePath cannot be read or
// written. The directory of restorePath must already exist
// (config.EnsureSecureDataDir).
func FixMetrics(primary uint64, others []uint64, restorePath string) error {
	if primary == 0 {
		return errors.New("sysconf: fix metrics: no primary interface")
	}
	metricsMu.Lock()
	defer metricsMu.Unlock()

	luids := uniqueLUIDs(append([]uint64{primary}, others...))
	saved, _, err := readRestore(restorePath)
	if err != nil {
		return fmt.Errorf("sysconf: fix metrics: %w", err)
	}
	// Read every interface before anything is changed.
	current := make(map[uint64]ifMetric, len(luids))
	for _, l := range luids {
		m, err := getIfMetric(l)
		if err != nil {
			return fmt.Errorf("sysconf: fix metrics: read interface %#x: %w", l, err)
		}
		current[l] = m
	}
	changed := false
	kept := saved[:0]
	known := make(map[uint64]bool, len(saved))
	for _, e := range saved {
		if m, ok := current[e.LUID]; ok && !strings.EqualFold(m.GUID, e.GUID) {
			changed = true // the LUID now belongs to another adapter
			continue
		}
		kept = append(kept, e)
		known[e.LUID] = true
	}
	saved = kept
	for _, l := range luids {
		if known[l] {
			continue
		}
		m := current[l]
		saved = append(saved, metricEntry{LUID: l, GUID: m.GUID, Metric: m.Metric, Automatic: m.Automatic})
		changed = true
	}
	if changed {
		if err := writeRestore(restorePath, saved); err != nil {
			return fmt.Errorf("sysconf: fix metrics: %w", err)
		}
	}

	var errs []error
	for _, l := range luids {
		metric := OtherMetric
		if l == primary {
			metric = PrimaryMetric
		}
		if err := setIfMetric(l, metric, false); err != nil {
			errs = append(errs, fmt.Errorf("interface %#x: %w", l, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("sysconf: fix metrics: %w", err)
	}
	return nil
}

// RestoreMetrics applies restore.json and then deletes it. Only entries whose
// LUID still exists with the saved GUID and whose metric is in 1..9999 are
// applied; an entry that restores the automatic metric needs no metric value.
// A missing file is not an error. When an accepted entry cannot be applied,
// or its interface exists but cannot be read, the file is kept so the restore
// can be retried.
func RestoreMetrics(restorePath string) error {
	metricsMu.Lock()
	defer metricsMu.Unlock()

	entries, exists, err := readRestore(restorePath)
	if err != nil {
		return fmt.Errorf("sysconf: restore metrics: %w", err)
	}
	if !exists {
		return nil
	}
	var errs []error
	for _, e := range entries {
		if !e.valid() {
			continue
		}
		cur, err := getIfMetric(e.LUID)
		if interfaceGone(err) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("interface %#x: %w", e.LUID, err))
			continue
		}
		if !strings.EqualFold(cur.GUID, e.GUID) {
			continue // the LUID now belongs to another adapter
		}
		if err := setIfMetric(e.LUID, e.Metric, e.Automatic); err != nil {
			errs = append(errs, fmt.Errorf("interface %#x: %w", e.LUID, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("sysconf: restore metrics: %w", err)
	}
	if err := removeFile(restorePath); err != nil {
		return fmt.Errorf("sysconf: restore metrics: %w", err)
	}
	return nil
}
