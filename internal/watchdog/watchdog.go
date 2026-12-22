// Package watchdog detects a hung service (spec 11): critical loops send
// heartbeats, an optional synthetic probe checks the whole path, and when
// either stays silent for the stall time the owner gets a report with a dump
// of every goroutine (the service then logs it and exits with code 2).
package watchdog

import (
	"context"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// maxCheckEvery is the check interval for production stall times.
	maxCheckEvery = time.Second
	// maxDump bounds the goroutine dump buffer.
	maxDump = 64 << 20
)

// Watchdog watches heartbeat sources and a synthetic probe.
//
// All times are kept as monotonic offsets from base, so steps of the wall
// clock (time synchronisation, a manual change) neither fake a silence nor
// hide one.
type Watchdog struct {
	stall      time.Duration
	onStall    func(report string)
	now        func() time.Time
	base       time.Time
	checkEvery time.Duration

	mu      sync.Mutex
	sources map[*source]struct{}
}

type source struct {
	name string
	last atomic.Int64 // latest beat, nanoseconds since Watchdog.base

	// Guarded by Watchdog.mu: a report was sent for the silence that followed
	// the beat at firedLast; only a newer beat re-arms the source.
	fired     bool
	firedLast int64
}

// New returns a watchdog that calls onStall when a source or the probe stays
// silent for stall. onStall nil means reports are dropped.
func New(stall time.Duration, onStall func(report string)) *Watchdog {
	if onStall == nil {
		onStall = func(string) {}
	}
	// Checks run every second, or more often when stall is so short that a
	// one-second check would overshoot it noticeably.
	every := min(maxCheckEvery, stall/4)
	if every < time.Millisecond {
		every = time.Millisecond
	}
	return &Watchdog{
		stall:      stall,
		onStall:    onStall,
		now:        time.Now,
		base:       time.Now(),
		checkEvery: every,
		sources:    make(map[*source]struct{}),
	}
}

// elapsed returns the monotonic time since w.base in nanoseconds.
func (w *Watchdog) elapsed() int64 { return int64(w.now().Sub(w.base)) }

// suspendGap is the pause of the check loop that is taken for a suspension
// of the whole process or machine rather than for a stall. A source beats at
// least every stall/2, so a pause shorter than stall/2 cannot make it look
// silent for the full stall time.
func (w *Watchdog) suspendGap() int64 {
	return int64(max(w.stall/2, 2*w.checkEvery))
}

// Register adds a heartbeat source; the returned beat function must be called
// at least every stall/2. A source silent for >= stall triggers onStall once
// per silence with a report containing its name and a goroutine dump
// (runtime.Stack with all=true); it is re-armed by its next beat. unregister
// is idempotent.
func (w *Watchdog) Register(name string) (beat func(), unregister func()) {
	s := &source{name: name}
	s.last.Store(w.elapsed())
	w.mu.Lock()
	w.sources[s] = struct{}{}
	w.mu.Unlock()
	beat = func() { s.last.Store(w.elapsed()) }
	unregister = func() {
		w.mu.Lock()
		delete(w.sources, s)
		w.mu.Unlock()
	}
	return beat, unregister
}

// Run checks the sources every second until ctx is done. When probe != nil it
// is called every `every` (at most one call in flight, each bounded by the
// stall time), and stall without a successful probe also triggers onStall,
// once per failure period. onStall is called from Run's goroutine.
//
// Silences are measured from the start of Run at the earliest. When the check
// loop itself did not run for half the stall time, the machine slept or
// hibernated (the monotonic clock of Windows keeps counting then) or the
// process was frozen: nobody could beat meanwhile, so every silence restarts
// at that moment instead of producing a false stall and a needless restart.
func (w *Watchdog) Run(ctx context.Context, probe func(context.Context) error, every time.Duration) {
	start := w.elapsed()
	var lastProbeOK atomic.Int64
	lastProbeOK.Store(start)
	var probing atomic.Bool
	probeFired := false
	var probeFiredLast int64
	floor, lastCheck := start, start

	startProbe := func() {
		if !probing.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer probing.Store(false)
			pctx, cancel := context.WithTimeout(ctx, w.stall)
			defer cancel()
			if probe(pctx) == nil {
				lastProbeOK.Store(w.elapsed())
			}
		}()
	}

	check := time.NewTicker(w.checkEvery)
	defer check.Stop()
	var probeTick <-chan time.Time
	if probe != nil {
		if every <= 0 {
			every = w.checkEvery
		}
		pt := time.NewTicker(every)
		defer pt.Stop()
		probeTick = pt.C
		startProbe()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-probeTick:
			startProbe()
		case <-check.C:
			now := w.elapsed()
			if now-lastCheck >= w.suspendGap() {
				floor = now
			}
			lastCheck = now
			stalled := w.stalledSources(now, floor)
			if probe != nil {
				last := lastProbeOK.Load()
				if probeFired && last != probeFiredLast {
					probeFired = false
				}
				if silent := now - max(last, floor); !probeFired && silent >= int64(w.stall) {
					probeFired, probeFiredLast = true, last
					stalled = append(stalled, fmt.Sprintf("synthetic probe (no success for %v)", round(silent)))
				}
			}
			if len(stalled) > 0 {
				w.onStall(report(stalled))
			}
		}
	}
}

// stalledSources returns the sources that just crossed the stall time, with
// silences measured from floor at the earliest, and re-arms the reported ones
// that beat again.
func (w *Watchdog) stalledSources(now, floor int64) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for s := range w.sources {
		last := s.last.Load()
		if s.fired {
			if last == s.firedLast {
				continue
			}
			s.fired = false
		}
		if silent := now - max(last, floor); silent >= int64(w.stall) {
			s.fired, s.firedLast = true, last
			out = append(out, fmt.Sprintf("%s (silent for %v)", s.name, round(silent)))
		}
	}
	sort.Strings(out)
	return out
}

func round(ns int64) time.Duration { return time.Duration(ns).Round(time.Millisecond) }

func report(stalled []string) string {
	var b strings.Builder
	b.WriteString("watchdog: stalled: ")
	b.WriteString(strings.Join(stalled, ", "))
	b.WriteString("\n\ngoroutine dump:\n")
	b.Write(dumpGoroutines())
	return b.String()
}

// dumpGoroutines returns the stacks of all goroutines.
func dumpGoroutines() []byte {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) || len(buf) >= maxDump {
			return buf[:n]
		}
		buf = make([]byte, 2*len(buf))
	}
}
