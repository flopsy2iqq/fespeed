package sysconf

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"golang.org/x/sys/windows"
)

const (
	guidEth    = "{1A2B3C4D-0E5A-4F1C-9D0B-5B1A2C3D4E5F}"
	guidMobile = "{11111111-2222-3333-4444-555555555555}"
	guidWifi   = "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"
	luidWifi   = uint64(0x0047_0000_0300_0000)
)

type setCall struct {
	luid      uint64
	metric    uint32
	automatic bool
}

// fakeIfs replaces the metric getter and setter with an in-memory table.
type fakeIfs struct {
	mu      sync.Mutex
	ifs     map[uint64]ifMetric
	sets    []setCall
	failGet map[uint64]bool
	failSet map[uint64]bool
}

func installFake(t *testing.T, ifs map[uint64]ifMetric) *fakeIfs {
	t.Helper()
	f := &fakeIfs{ifs: ifs, failGet: map[uint64]bool{}, failSet: map[uint64]bool{}}
	oldGet, oldSet := getIfMetric, setIfMetric
	getIfMetric = f.get
	setIfMetric = f.set
	t.Cleanup(func() { getIfMetric, setIfMetric = oldGet, oldSet })
	return f
}

// get fails like GetIpInterfaceEntry: ERROR_NOT_FOUND for an interface that
// does not exist, another error for one that cannot be read right now.
func (f *fakeIfs) get(luid uint64) (ifMetric, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.ifs[luid]
	if !ok {
		return ifMetric{}, windows.ERROR_NOT_FOUND
	}
	if f.failGet[luid] {
		return ifMetric{}, windows.ERROR_GEN_FAILURE
	}
	return m, nil
}

func (f *fakeIfs) set(luid uint64, metric uint32, automatic bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failSet[luid] {
		return errors.New("access denied")
	}
	m, ok := f.ifs[luid]
	if !ok {
		return errors.New("element not found")
	}
	f.sets = append(f.sets, setCall{luid, metric, automatic})
	m.Automatic = automatic
	if !automatic {
		m.Metric = metric
	}
	f.ifs[luid] = m
	return nil
}

func (f *fakeIfs) state(luid uint64) ifMetric {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ifs[luid]
}

func (f *fakeIfs) setCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sets)
}

func threeInterfaces() map[uint64]ifMetric {
	return map[uint64]ifMetric{
		luidEth:    {GUID: guidEth, Metric: 25, Automatic: true},
		luidMobile: {GUID: guidMobile, Metric: 25, Automatic: true},
		luidWifi:   {GUID: guidWifi, Metric: 40, Automatic: false},
	}
}

func wantState(t *testing.T, f *fakeIfs, luid uint64, want ifMetric) {
	t.Helper()
	if got := f.state(luid); got != want {
		t.Fatalf("interface %#x = %+v, want %+v", luid, got, want)
	}
}

func TestFixAndRestoreMetrics(t *testing.T) {
	f := installFake(t, threeInterfaces())
	path := filepath.Join(t.TempDir(), "restore.json")

	if !EqualMetrics([]uint64{luidEth, luidMobile, luidWifi}) {
		t.Fatal("EqualMetrics = false before the fix, want true (25 and 25)")
	}
	if err := FixMetrics(luidEth, []uint64{luidMobile, luidWifi}, path); err != nil {
		t.Fatalf("FixMetrics: %v", err)
	}
	wantState(t, f, luidEth, ifMetric{GUID: guidEth, Metric: PrimaryMetric})
	wantState(t, f, luidMobile, ifMetric{GUID: guidMobile, Metric: OtherMetric})
	wantState(t, f, luidWifi, ifMetric{GUID: guidWifi, Metric: OtherMetric})
	if EqualMetrics([]uint64{luidEth, luidMobile}) {
		t.Fatal("EqualMetrics = true after the fix, want false")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("restore file missing after FixMetrics: %v", err)
	}

	if err := RestoreMetrics(path); err != nil {
		t.Fatalf("RestoreMetrics: %v", err)
	}
	wantState(t, f, luidEth, ifMetric{GUID: guidEth, Metric: 10, Automatic: true})
	wantState(t, f, luidMobile, ifMetric{GUID: guidMobile, Metric: 100, Automatic: true})
	wantState(t, f, luidWifi, ifMetric{GUID: guidWifi, Metric: 40})
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restore file still present after RestoreMetrics: %v", err)
	}
}

func TestFixMetricsKeepsOriginalValues(t *testing.T) {
	f := installFake(t, threeInterfaces())
	path := filepath.Join(t.TempDir(), "restore.json")
	if err := FixMetrics(luidEth, []uint64{luidWifi}, path); err != nil {
		t.Fatal(err)
	}
	// A second fix sees 10/100 as the current values; they must not replace
	// the saved originals.
	if err := FixMetrics(luidEth, []uint64{luidWifi}, path); err != nil {
		t.Fatal(err)
	}
	if err := RestoreMetrics(path); err != nil {
		t.Fatal(err)
	}
	wantState(t, f, luidEth, ifMetric{GUID: guidEth, Metric: PrimaryMetric, Automatic: true})
	wantState(t, f, luidWifi, ifMetric{GUID: guidWifi, Metric: 40})
}

func TestFixMetricsAddsNewInterfacesToExistingFile(t *testing.T) {
	f := installFake(t, threeInterfaces())
	path := filepath.Join(t.TempDir(), "restore.json")
	if err := FixMetrics(luidEth, []uint64{luidMobile}, path); err != nil {
		t.Fatal(err)
	}
	if err := FixMetrics(luidEth, []uint64{luidMobile, luidWifi}, path); err != nil {
		t.Fatal(err)
	}
	entries, exists, err := readRestore(path)
	if err != nil || !exists {
		t.Fatalf("readRestore: exists=%v err=%v", exists, err)
	}
	if len(entries) != 3 {
		t.Fatalf("restore file has %d entries, want 3: %+v", len(entries), entries)
	}
	if err := RestoreMetrics(path); err != nil {
		t.Fatal(err)
	}
	wantState(t, f, luidWifi, ifMetric{GUID: guidWifi, Metric: 40})
	if got := f.state(luidMobile); !got.Automatic {
		t.Fatalf("mobile not restored to automatic: %+v", got)
	}
}

// An entry saved for a LUID that now belongs to another adapter (other GUID)
// can never be restored; it must not stop FixMetrics from saving the current
// adapter's original value.
func TestFixMetricsReplacesEntryOfAnotherAdapter(t *testing.T) {
	f := installFake(t, threeInterfaces())
	path := filepath.Join(t.TempDir(), "restore.json")
	stale := []metricEntry{{LUID: luidMobile, GUID: guidWifi, Metric: 60}}
	if err := writeRestore(path, stale); err != nil {
		t.Fatal(err)
	}
	if err := FixMetrics(luidEth, []uint64{luidMobile}, path); err != nil {
		t.Fatal(err)
	}
	wantState(t, f, luidMobile, ifMetric{GUID: guidMobile, Metric: OtherMetric})
	if err := RestoreMetrics(path); err != nil {
		t.Fatal(err)
	}
	wantState(t, f, luidMobile, ifMetric{GUID: guidMobile, Metric: OtherMetric, Automatic: true})
	wantState(t, f, luidEth, ifMetric{GUID: guidEth, Metric: PrimaryMetric, Automatic: true})
}

// A saved interface that cannot be read must not leave the others changed.
func TestFixMetricsKnownInterfaceReadErrorChangesNothing(t *testing.T) {
	f := installFake(t, threeInterfaces())
	path := filepath.Join(t.TempDir(), "restore.json")
	if err := FixMetrics(luidEth, []uint64{luidMobile}, path); err != nil {
		t.Fatal(err)
	}
	before := f.setCount()
	f.mu.Lock()
	f.failGet[luidMobile] = true
	f.mu.Unlock()
	if err := FixMetrics(luidEth, []uint64{luidMobile, luidWifi}, path); err == nil {
		t.Fatal("FixMetrics succeeded although a saved interface could not be read")
	}
	if n := f.setCount(); n != before {
		t.Fatalf("setter called %d more times, want 0", n-before)
	}
}

func TestFixMetricsPrimaryListedAsOther(t *testing.T) {
	f := installFake(t, threeInterfaces())
	path := filepath.Join(t.TempDir(), "restore.json")
	if err := FixMetrics(luidEth, []uint64{luidEth, luidMobile, luidMobile}, path); err != nil {
		t.Fatal(err)
	}
	wantState(t, f, luidEth, ifMetric{GUID: guidEth, Metric: PrimaryMetric})
	wantState(t, f, luidMobile, ifMetric{GUID: guidMobile, Metric: OtherMetric})
	if n := f.setCount(); n != 2 {
		t.Fatalf("setter called %d times, want 2", n)
	}
}

func TestFixMetricsReadErrorChangesNothing(t *testing.T) {
	f := installFake(t, threeInterfaces())
	f.failGet[luidWifi] = true
	path := filepath.Join(t.TempDir(), "restore.json")
	if err := FixMetrics(luidEth, []uint64{luidMobile, luidWifi}, path); err == nil {
		t.Fatal("FixMetrics succeeded although one interface could not be read")
	}
	if n := f.setCount(); n != 0 {
		t.Fatalf("setter called %d times, want 0", n)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restore file written although nothing was changed: %v", err)
	}
}

func TestFixMetricsRejectsCorruptRestoreFile(t *testing.T) {
	f := installFake(t, threeInterfaces())
	path := filepath.Join(t.TempDir(), "restore.json")
	if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := FixMetrics(luidEth, []uint64{luidMobile}, path); err == nil {
		t.Fatal("FixMetrics succeeded with a corrupt restore file")
	}
	if n := f.setCount(); n != 0 {
		t.Fatalf("setter called %d times, want 0", n)
	}
	if b, _ := os.ReadFile(path); string(b) != "garbage" {
		t.Fatalf("corrupt restore file was overwritten: %q", b)
	}
}

func TestFixMetricsNeedsPrimary(t *testing.T) {
	installFake(t, threeInterfaces())
	if err := FixMetrics(0, []uint64{luidMobile}, filepath.Join(t.TempDir(), "restore.json")); err == nil {
		t.Fatal("FixMetrics accepted primary LUID 0")
	}
}

func TestRestoreMetricsSkipsUnknownAndInvalid(t *testing.T) {
	f := installFake(t, map[uint64]ifMetric{
		luidEth:    {GUID: guidEth, Metric: PrimaryMetric},
		luidMobile: {GUID: guidMobile, Metric: OtherMetric},
		luidWifi:   {GUID: guidWifi, Metric: OtherMetric},
	})
	path := filepath.Join(t.TempDir(), "restore.json")
	entries := []metricEntry{
		{LUID: luidEth, GUID: guidEth, Metric: 25},                       // valid
		{LUID: luidMobile, GUID: guidWifi, Metric: 35},                   // GUID does not match the LUID
		{LUID: luidWifi, GUID: guidWifi, Metric: 0},                      // metric out of range
		{LUID: 0x0006_0000_7700_0000, GUID: guidEth, Metric: 30},         // LUID does not exist
		{LUID: luidWifi, GUID: guidWifi, Metric: 12000},                  // metric out of range
		{LUID: luidWifi, GUID: "{not a guid}", Metric: 20},               // malformed GUID
		{LUID: luidWifi, Metric: 20},                                     // no GUID
		{LUID: luidMobile, GUID: guidMobile, Metric: 0, Automatic: true}, // valid automatic
	}
	if err := writeRestore(path, entries); err != nil {
		t.Fatal(err)
	}
	if err := RestoreMetrics(path); err != nil {
		t.Fatalf("RestoreMetrics: %v", err)
	}
	wantState(t, f, luidEth, ifMetric{GUID: guidEth, Metric: 25})
	wantState(t, f, luidMobile, ifMetric{GUID: guidMobile, Metric: OtherMetric, Automatic: true})
	wantState(t, f, luidWifi, ifMetric{GUID: guidWifi, Metric: OtherMetric})
	if n := f.setCount(); n != 2 {
		t.Fatalf("setter called %d times, want 2", n)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restore file still present: %v", err)
	}
}

func TestRestoreMetricsSetErrorKeepsFile(t *testing.T) {
	f := installFake(t, threeInterfaces())
	path := filepath.Join(t.TempDir(), "restore.json")
	if err := FixMetrics(luidEth, []uint64{luidMobile}, path); err != nil {
		t.Fatal(err)
	}
	f.failSet[luidMobile] = true
	if err := RestoreMetrics(path); err == nil {
		t.Fatal("RestoreMetrics succeeded although a setter failed")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("restore file removed after a failed restore: %v", err)
	}
	// The interface that could be restored was restored.
	if got := f.state(luidEth); !got.Automatic {
		t.Fatalf("ethernet not restored: %+v", got)
	}
}

// An interface that exists but cannot be read right now is not "gone": the
// saved original must survive for a later retry instead of being deleted.
func TestRestoreMetricsReadErrorKeepsFile(t *testing.T) {
	f := installFake(t, threeInterfaces())
	path := filepath.Join(t.TempDir(), "restore.json")
	if err := FixMetrics(luidEth, []uint64{luidMobile}, path); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.failGet[luidMobile] = true
	f.mu.Unlock()
	if err := RestoreMetrics(path); err == nil {
		t.Fatal("RestoreMetrics succeeded although an interface could not be read")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("restore file removed although an entry was not applied: %v", err)
	}
	if got := f.state(luidEth); !got.Automatic {
		t.Fatalf("ethernet not restored: %+v", got)
	}

	f.mu.Lock()
	f.failGet[luidMobile] = false
	f.mu.Unlock()
	if err := RestoreMetrics(path); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if got := f.state(luidMobile); !got.Automatic {
		t.Fatalf("mobile not restored on retry: %+v", got)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("restore file still present after a full restore: %v", err)
	}
}

func TestRestoreMetricsMissingFile(t *testing.T) {
	f := installFake(t, threeInterfaces())
	if err := RestoreMetrics(filepath.Join(t.TempDir(), "restore.json")); err != nil {
		t.Fatalf("RestoreMetrics(missing) = %v, want nil", err)
	}
	if n := f.setCount(); n != 0 {
		t.Fatalf("setter called %d times, want 0", n)
	}
}

func TestEqualMetricsIgnoresDuplicatesAndUnknown(t *testing.T) {
	f := installFake(t, threeInterfaces())
	f.failGet[luidMobile] = true
	if EqualMetrics([]uint64{luidEth, luidEth}) {
		t.Fatal("EqualMetrics counted the same LUID twice")
	}
	if EqualMetrics([]uint64{luidEth, luidMobile, luidWifi}) {
		t.Fatal("EqualMetrics used an unreadable interface")
	}
	if EqualMetrics(nil) {
		t.Fatal("EqualMetrics(nil) = true")
	}
}

func TestMetricsConcurrentCalls(t *testing.T) {
	installFake(t, threeInterfaces())
	path := filepath.Join(t.TempDir(), "restore.json")
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := FixMetrics(luidEth, []uint64{luidMobile, luidWifi}, path); err != nil {
				errs <- err
			}
		}()
		go func() {
			defer wg.Done()
			_ = EqualMetrics([]uint64{luidEth, luidMobile})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("FixMetrics: %v", err)
	}
	entries, _, err := readRestore(path)
	if err != nil || len(entries) != 3 {
		t.Fatalf("restore file after concurrent fixes: %d entries, err %v", len(entries), err)
	}
	if entries[0].Metric != 25 || !entries[0].Automatic {
		t.Fatalf("original ethernet value lost: %+v", entries[0])
	}
}
