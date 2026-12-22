package procmap

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// fakeOS is an in-memory view of the socket tables and process names.
type fakeOS struct {
	mu        sync.Mutex
	tcp, udp  map[uint16]uint32
	names     map[uint32]string
	loadErr   error
	loads     int
	nameCalls map[uint32]int
}

func newFakeOS() *fakeOS {
	return &fakeOS{
		tcp:       map[uint16]uint32{},
		udp:       map[uint16]uint32{},
		names:     map[uint32]string{},
		nameCalls: map[uint32]int{},
	}
}

func (f *fakeOS) load() (portTables, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loads++
	if f.loadErr != nil {
		return portTables{}, f.loadErr
	}
	t := portTables{tcp: map[uint16]uint32{}, udp: map[uint16]uint32{}}
	for k, v := range f.tcp {
		t.tcp[k] = v
	}
	for k, v := range f.udp {
		t.udp[k] = v
	}
	return t, nil
}

func (f *fakeOS) exeName(pid uint32) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nameCalls[pid]++
	name, ok := f.names[pid]
	if !ok {
		return "", errors.New("no such process")
	}
	return name, nil
}

func (f *fakeOS) loadCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loads
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func setup() (*fakeOS, *fakeClock, *Map) {
	f := newFakeOS()
	c := &fakeClock{t: time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)}
	return f, c, newMap(f.load, f.exeName, c.now)
}

func expect(t *testing.T, m *Map, proto model.Proto, port uint16, wantExe string, wantPID uint32, wantOK bool) {
	t.Helper()
	exe, pid, ok := m.Lookup(proto, port)
	if exe != wantExe || pid != wantPID || ok != wantOK {
		t.Fatalf("Lookup(%v, %d) = (%q, %d, %v), want (%q, %d, %v)",
			proto, port, exe, pid, ok, wantExe, wantPID, wantOK)
	}
}

func TestLookupFirstCallLoadsTables(t *testing.T) {
	f, _, m := setup()
	f.tcp[50000] = 100
	f.udp[50000] = 200
	f.names[100] = "chrome.exe"
	f.names[200] = "discord.exe"

	expect(t, m, model.ProtoTCP, 50000, "chrome.exe", 100, true)
	expect(t, m, model.ProtoUDP, 50000, "discord.exe", 200, true)
	if f.loadCount() != 1 {
		t.Fatalf("loads = %d, want 1", f.loadCount())
	}
}

func TestLookupUnknownProto(t *testing.T) {
	f, _, m := setup()
	f.tcp[1] = 1
	f.names[1] = "a.exe"
	expect(t, m, model.Proto(1), 1, "", 0, false)
}

// A new flow's socket is almost always younger than the cached tables, so a
// miss must read them again even when they are less than a second old:
// otherwise, with steady traffic, nearly every new flow would miss.
func TestLookupMissOnFreshCacheReadsTablesAgain(t *testing.T) {
	f, c, m := setup()
	f.names[100] = "game.exe"

	expect(t, m, model.ProtoUDP, 40000, "", 0, false) // initial load, miss
	if f.loadCount() != 1 {
		t.Fatalf("loads = %d after the first miss, want 1 (the load of this call is fresh)", f.loadCount())
	}
	f.udp[40000] = 100 // socket opened after the load

	c.advance(500 * time.Millisecond)
	expect(t, m, model.ProtoUDP, 40000, "game.exe", 100, true) // synchronous reload on the miss
	if f.loadCount() != 2 {
		t.Fatalf("loads = %d, want 2", f.loadCount())
	}
}

// The decision must not depend on the clock: on Windows time.Now advances in
// coarse ticks, so a socket can be created within the tick of the last load.
func TestLookupMissReloadsWithinTheSameClockTick(t *testing.T) {
	f, _, m := setup()
	f.names[100] = "game.exe"
	f.names[200] = "voip.exe"
	f.tcp[1] = 100
	expect(t, m, model.ProtoTCP, 1, "game.exe", 100, true)

	f.tcp[2] = 200 // the clock does not move at all
	expect(t, m, model.ProtoTCP, 2, "voip.exe", 200, true)
	if f.loadCount() != 2 {
		t.Fatalf("loads = %d, want 2", f.loadCount())
	}
}

func TestLookupMissReadsAtMostOncePerCall(t *testing.T) {
	f, c, m := setup()
	expect(t, m, model.ProtoTCP, 1, "", 0, false)
	c.advance(2 * time.Second)                    // stale cache: this call reloads ...
	expect(t, m, model.ProtoTCP, 1, "", 0, false) // ... and that fresh load is final
	if f.loadCount() != 2 {
		t.Fatalf("loads = %d, want 2", f.loadCount())
	}
	expect(t, m, model.ProtoTCP, 1, "", 0, false) // a later miss reads once more
	if f.loadCount() != 3 {
		t.Fatalf("loads = %d, want 3", f.loadCount())
	}
}

// A burst of new flows (a page load): every socket is opened just before its
// lookup, while other lookups keep the cache fresh. Each must be found.
func TestLookupBurstOfNewSockets(t *testing.T) {
	f, _, m := setup()
	f.names[100] = "browser.exe"
	expect(t, m, model.ProtoTCP, 1, "", 0, false) // warm cache

	var wg sync.WaitGroup
	for g := 0; g < 10; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				port := uint16(50000 + g*10 + i)
				f.mu.Lock()
				f.tcp[port] = 100 // the app connects ...
				f.mu.Unlock()
				// ... and its SYN reaches the engine.
				if exe, pid, ok := m.Lookup(model.ProtoTCP, port); !ok || exe != "browser.exe" || pid != 100 {
					t.Errorf("Lookup(tcp, %d) = (%q, %d, %v)", port, exe, pid, ok)
				}
			}
		}(g)
	}
	wg.Wait()
	if n := f.loadCount(); n > 51 {
		t.Fatalf("loads = %d for 50 lookups, want at most one per lookup", n)
	}
}

func TestLookupHitWithinASecondUsesCache(t *testing.T) {
	f, c, m := setup()
	f.tcp[50000] = 100
	f.names[100] = "chrome.exe"

	expect(t, m, model.ProtoTCP, 50000, "chrome.exe", 100, true)
	c.advance(999 * time.Millisecond)
	expect(t, m, model.ProtoTCP, 50000, "chrome.exe", 100, true)
	if f.loadCount() != 1 {
		t.Fatalf("loads = %d, want 1", f.loadCount())
	}
}

func TestLookupStaleHitIsRefreshed(t *testing.T) {
	f, c, m := setup()
	f.tcp[50000] = 100
	f.names[100] = "chrome.exe"
	f.names[300] = "game.exe"
	expect(t, m, model.ProtoTCP, 50000, "chrome.exe", 100, true)

	// The port was closed and reused by another process.
	f.tcp[50000] = 300
	c.advance(5 * time.Second)
	expect(t, m, model.ProtoTCP, 50000, "game.exe", 300, true)
}

func TestExeNameCachedByPID(t *testing.T) {
	f, c, m := setup()
	f.tcp[1] = 100
	f.tcp[2] = 100
	f.names[100] = "chrome.exe"

	expect(t, m, model.ProtoTCP, 1, "chrome.exe", 100, true)
	expect(t, m, model.ProtoTCP, 2, "chrome.exe", 100, true)
	c.advance(2 * time.Second)
	expect(t, m, model.ProtoTCP, 1, "chrome.exe", 100, true) // reload, PID still present
	if f.nameCalls[100] != 1 {
		t.Fatalf("exeName(100) called %d times, want 1", f.nameCalls[100])
	}
}

func TestExeNameForgottenWhenPIDDisappears(t *testing.T) {
	f, c, m := setup()
	f.tcp[1] = 100
	f.names[100] = "old.exe"
	expect(t, m, model.ProtoTCP, 1, "old.exe", 100, true)

	// Process 100 exits: a reload no longer sees it.
	delete(f.tcp, 1)
	c.advance(time.Second)
	expect(t, m, model.ProtoTCP, 1, "", 0, false)

	// The PID is reused by another program.
	f.tcp[1] = 100
	f.names[100] = "new.exe"
	c.advance(time.Second)
	expect(t, m, model.ProtoTCP, 1, "new.exe", 100, true)
}

func TestExeNameFailureReportsPID(t *testing.T) {
	f, _, m := setup()
	f.tcp[1] = 100 // no name known for PID 100
	expect(t, m, model.ProtoTCP, 1, "", 100, false)
}

func TestLoadErrorKeepsCacheAndRateLimits(t *testing.T) {
	f, c, m := setup()
	f.tcp[1] = 100
	f.names[100] = "a.exe"
	expect(t, m, model.ProtoTCP, 1, "a.exe", 100, true)

	f.loadErr = errors.New("boom")
	c.advance(time.Second)
	expect(t, m, model.ProtoTCP, 1, "a.exe", 100, true) // failed reload keeps old data
	expect(t, m, model.ProtoTCP, 2, "", 0, false)       // miss right after: no retry
	if f.loadCount() != 2 {
		t.Fatalf("loads = %d, want 2", f.loadCount())
	}
}

func TestLookupConcurrent(t *testing.T) {
	f, c, m := setup()
	for p := uint16(1); p <= 64; p++ {
		f.tcp[p] = uint32(p)
		f.udp[p] = uint32(p)
		f.names[uint32(p)] = "x.exe"
	}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				port := uint16(i%64 + 1)
				proto := model.ProtoTCP
				if (g+i)%2 == 0 {
					proto = model.ProtoUDP
				}
				if exe, pid, ok := m.Lookup(proto, port); !ok || exe != "x.exe" || pid != uint32(port) {
					t.Errorf("Lookup(%v, %d) = (%q, %d, %v)", proto, port, exe, pid, ok)
					return
				}
				if i%50 == 0 {
					c.advance(300 * time.Millisecond)
				}
			}
		}(g)
	}
	wg.Wait()
}
