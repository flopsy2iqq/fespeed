package watchdog

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// recorder collects onStall reports.
type recorder struct {
	mu      sync.Mutex
	reports []string
	signal  chan struct{}
}

func newRecorder() *recorder { return &recorder{signal: make(chan struct{}, 16)} }

func (r *recorder) onStall(report string) {
	r.mu.Lock()
	r.reports = append(r.reports, report)
	r.mu.Unlock()
	select {
	case r.signal <- struct{}{}:
	default:
	}
}

func (r *recorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.reports...)
}

// run starts w.Run in the background and returns a stop function that waits
// for Run to return.
func run(t *testing.T, w *Watchdog, probe func(context.Context) error, every time.Duration) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx, probe, every)
	}()
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("Run did not return after cancel")
		}
	}
}

func waitReport(t *testing.T, r *recorder, within time.Duration) {
	t.Helper()
	select {
	case <-r.signal:
	case <-time.After(within):
		t.Fatalf("no stall reported within %v", within)
	}
}

const stall = 200 * time.Millisecond

func TestBeatingSourceDoesNotStall(t *testing.T) {
	t.Parallel()
	rec := newRecorder()
	w := New(stall, rec.onStall)
	beat, unregister := w.Register("tun-read")
	defer unregister()
	stopBeat := make(chan struct{})
	go func() {
		tk := time.NewTicker(stall / 10)
		defer tk.Stop()
		for {
			select {
			case <-stopBeat:
				return
			case <-tk.C:
				beat()
			}
		}
	}()
	stop := run(t, w, nil, 0)
	time.Sleep(4 * stall)
	stop()
	close(stopBeat)
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("unexpected stall reports: %q", got)
	}
}

func TestSilentSourceStallsOnceWithDump(t *testing.T) {
	t.Parallel()
	rec := newRecorder()
	w := New(stall, rec.onStall)
	w.Register("relay")
	stop := run(t, w, nil, 0)
	waitReport(t, rec, 5*stall)
	time.Sleep(3 * stall) // still silent: no second report
	stop()

	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("got %d reports, want exactly 1", len(got))
	}
	if !strings.Contains(got[0], "relay") {
		t.Fatalf("report does not name the source:\n%s", got[0])
	}
	if !strings.Contains(got[0], "goroutine ") {
		t.Fatalf("report has no goroutine dump:\n%s", got[0])
	}
	// The dump covers all goroutines, including this test's own.
	if !strings.Contains(got[0], "TestSilentSourceStallsOnceWithDump") {
		t.Fatalf("goroutine dump is not taken with all=true")
	}
}

func TestSourceThatStopsBeatingStalls(t *testing.T) {
	t.Parallel()
	rec := newRecorder()
	w := New(stall, rec.onStall)
	beat, _ := w.Register("dnsproxy")
	stop := run(t, w, nil, 0)
	defer stop()
	start := time.Now()
	for time.Since(start) < 2*stall {
		beat()
		time.Sleep(stall / 10)
	}
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("stall reported while beating: %q", got)
	}
	waitReport(t, rec, 5*stall)
	if got := rec.all(); len(got) != 1 || !strings.Contains(got[0], "dnsproxy") {
		t.Fatalf("reports = %q, want one naming dnsproxy", got)
	}
}

func TestUnregisteredSourceIsIgnored(t *testing.T) {
	t.Parallel()
	rec := newRecorder()
	w := New(stall, rec.onStall)
	_, unregister := w.Register("forwarder")
	unregister()
	unregister() // idempotent
	stop := run(t, w, nil, 0)
	time.Sleep(3 * stall)
	stop()
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("unexpected stall reports: %q", got)
	}
}

func TestStallRearmsAfterBeat(t *testing.T) {
	t.Parallel()
	rec := newRecorder()
	w := New(stall, rec.onStall)
	beat, _ := w.Register("tun-write")
	stop := run(t, w, nil, 0)
	defer stop()
	waitReport(t, rec, 5*stall)
	beat()
	waitReport(t, rec, 5*stall)
	if got := rec.all(); len(got) != 2 {
		t.Fatalf("got %d reports, want 2 (one per stall episode)", len(got))
	}
}

func TestFailingProbeStalls(t *testing.T) {
	t.Parallel()
	rec := newRecorder()
	w := New(stall, rec.onStall)
	var mu sync.Mutex
	calls := 0
	probe := func(context.Context) error {
		mu.Lock()
		calls++
		mu.Unlock()
		return errors.New("no answer")
	}
	stop := run(t, w, probe, stall/10)
	waitReport(t, rec, 5*stall)
	stop()
	got := rec.all()
	if len(got) != 1 || !strings.Contains(got[0], "probe") {
		t.Fatalf("reports = %q, want one probe stall", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls < 3 {
		t.Fatalf("probe called %d times, want it called every interval", calls)
	}
}

func TestSucceedingProbeKeepsQuiet(t *testing.T) {
	t.Parallel()
	rec := newRecorder()
	w := New(stall, rec.onStall)
	stop := run(t, w, func(context.Context) error { return nil }, stall/10)
	time.Sleep(4 * stall)
	stop()
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("unexpected stall reports: %q", got)
	}
}

func TestHungProbeStalls(t *testing.T) {
	t.Parallel()
	rec := newRecorder()
	w := New(stall, rec.onStall)
	released := make(chan struct{}, 64)
	probe := func(ctx context.Context) error {
		<-ctx.Done()
		released <- struct{}{}
		return ctx.Err()
	}
	stop := run(t, w, probe, stall/10)
	waitReport(t, rec, 5*stall)
	stop()
	select {
	case <-released:
	case <-time.After(2 * time.Second):
		t.Fatalf("hung probe was never cancelled")
	}
}

// jumpClock is the real clock plus an offset that a test can move forward,
// like the monotonic clock after the machine wakes from sleep.
type jumpClock struct{ off atomic.Int64 }

func (c *jumpClock) now() time.Time       { return time.Now().Add(time.Duration(c.off.Load())) }
func (c *jumpClock) jump(d time.Duration) { c.off.Add(int64(d)) }

func TestSuspendedMachineDoesNotStall(t *testing.T) {
	t.Parallel()
	rec := newRecorder()
	w := New(stall, rec.onStall)
	clk := &jumpClock{}
	w.now = clk.now
	var asleep atomic.Bool
	beat, _ := w.Register("tun-read")
	stopBeat := make(chan struct{})
	go func() {
		tk := time.NewTicker(stall / 10)
		defer tk.Stop()
		for {
			select {
			case <-stopBeat:
				return
			case <-tk.C:
				if !asleep.Load() {
					beat()
				}
			}
		}
	}()
	probe := func(context.Context) error {
		if asleep.Load() {
			return errors.New("asleep")
		}
		return nil
	}
	stop := run(t, w, probe, stall/10)
	time.Sleep(2 * stall)

	// The machine sleeps: nothing beats and no probe succeeds, and on wake-up
	// the clock has moved on by far more than the stall time.
	asleep.Store(true)
	clk.jump(10 * stall)
	time.Sleep(2 * w.checkEvery) // the first checks after waking see the long silence
	asleep.Store(false)
	time.Sleep(3 * stall)
	stop()
	close(stopBeat)
	if got := rec.all(); len(got) != 0 {
		t.Fatalf("stall reported after a suspension: %q", got)
	}
}

func TestSilentSourceIsNotReportedAgainAfterSuspension(t *testing.T) {
	t.Parallel()
	rec := newRecorder()
	w := New(stall, rec.onStall)
	clk := &jumpClock{}
	w.now = clk.now
	w.Register("relay")
	stop := run(t, w, nil, 0)
	defer stop()
	waitReport(t, rec, 5*stall)
	// A suspension restarts the silence clocks, but only a beat re-arms a
	// source that was already reported.
	clk.jump(10 * stall)
	time.Sleep(3 * stall)
	if got := rec.all(); len(got) != 1 {
		t.Fatalf("got %d reports, want 1", len(got))
	}
}

func TestRunReturnsOnCancel(t *testing.T) {
	t.Parallel()
	w := New(10*time.Second, func(string) {})
	stop := run(t, w, func(context.Context) error { return nil }, time.Second)
	time.Sleep(20 * time.Millisecond)
	stop()
}
