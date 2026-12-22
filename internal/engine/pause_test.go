package engine

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

var t0 = time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)

// healthy returns inputs under which interception may run.
func healthy(now time.Time, active bool) pauseInputs {
	return pauseInputs{now: now, active: active, power: true, enabled: 1, anyUp: true}
}

func TestPausePriority(t *testing.T) {
	all := func() pauseInputs {
		in := healthy(t0, true)
		in.power = false
		in.force = model.PauseCrashLoop
		in.enabled = 0
		in.forwarding, in.forwardingWho = true, "Ethernet"
		in.loopUntil = t0.Add(time.Minute)
		in.otherVPN, in.otherVPNWho = true, "WireGuard"
		return in
	}
	steps := []struct {
		clear  func(*pauseInputs)
		want   model.PauseReason
		detail string
	}{
		{func(*pauseInputs) {}, model.PauseOff, ""},
		{func(in *pauseInputs) { in.power = true }, model.PauseCrashLoop, ""},
		{func(in *pauseInputs) { in.force = model.PauseNone }, model.PauseNoSources, ""},
		{func(in *pauseInputs) { in.enabled = 2 }, model.PauseForwarding, "Ethernet"},
		{func(in *pauseInputs) { in.forwarding = false }, model.PauseLoop, ""},
		{func(in *pauseInputs) { in.loopUntil = time.Time{} }, model.PauseOtherVPN, "WireGuard"},
	}
	in := all()
	for i, s := range steps {
		s.clear(&in)
		// A fresh pauser per step: held reasons of earlier steps must not leak.
		p := newPauser()
		got, detail := p.decide(in)
		if got != s.want || detail != s.detail {
			t.Fatalf("step %d: got %q (%q), want %q (%q)", i, got, detail, s.want, s.detail)
		}
	}
	in.otherVPN = false
	if got, _ := newPauser().decide(in); got != model.PauseNone {
		t.Fatalf("all clear: got %q", got)
	}
}

func TestPauseOffResumesAtOnce(t *testing.T) {
	p := newPauser()
	in := healthy(t0, true)
	in.power = false
	if got, _ := p.decide(in); got != model.PauseOff {
		t.Fatalf("got %q", got)
	}
	p.set(model.PauseOff, "")
	in = healthy(t0.Add(time.Second), false)
	if got, _ := p.decide(in); got != model.PauseNone {
		t.Fatalf("power on: got %q, want resume at once", got)
	}
}

func TestPauseHeldReasonNeedsFiveClearSeconds(t *testing.T) {
	for _, reason := range []model.PauseReason{model.PauseForwarding, model.PauseLoop, model.PauseOtherVPN} {
		t.Run(string(reason), func(t *testing.T) {
			p := newPauser()
			in := healthy(t0, true)
			switch reason {
			case model.PauseForwarding:
				in.forwarding, in.forwardingWho = true, "Wi-Fi"
			case model.PauseLoop:
				in.loopUntil = t0 // the loop pause ends now
			case model.PauseOtherVPN:
				in.otherVPN, in.otherVPNWho = true, "VPN"
			}
			if got, _ := p.decide(in); got != reason {
				t.Fatalf("got %q", got)
			}
			p.set(reason, "")
			for _, d := range []time.Duration{time.Second, 4900 * time.Millisecond} {
				if got, _ := p.decide(healthy(t0.Add(d), false)); got != reason {
					t.Fatalf("after %v clear: got %q, want still %q", d, got, reason)
				}
			}
			if got, _ := p.decide(healthy(t0.Add(5*time.Second), false)); got != model.PauseNone {
				t.Fatalf("after 5 s clear: got %q", got)
			}
		})
	}
}

func TestPauseLoopHoldsFiveSecondsAfterItsEnd(t *testing.T) {
	p := newPauser()
	in := healthy(t0, true)
	in.loopUntil = t0.Add(loopHold)
	if got, _ := p.decide(in); got != model.PauseLoop {
		t.Fatalf("got %q", got)
	}
	p.set(model.PauseLoop, "")
	// Nobody evaluated between the loop packet and now: the hold still
	// counts from the end of the loop pause, not from the last look.
	in = healthy(t0.Add(loopHold+4*time.Second), false)
	in.loopUntil = t0.Add(loopHold)
	if got, _ := p.decide(in); got != model.PauseLoop {
		t.Fatalf("4 s after the loop pause ended: got %q", got)
	}
	in.now = t0.Add(loopHold + resumeHold)
	if got, _ := p.decide(in); got != model.PauseNone {
		t.Fatalf("5 s after: got %q", got)
	}
}

func TestPauseHeldDetailSurvivesClearing(t *testing.T) {
	p := newPauser()
	in := healthy(t0, true)
	in.otherVPN, in.otherVPNWho = true, "WireGuard"
	p.decide(in)
	got, detail := p.decide(healthy(t0.Add(2*time.Second), false))
	if got != model.PauseOtherVPN || detail != "WireGuard" {
		t.Fatalf("got %q (%q)", got, detail)
	}
}

func TestPauseAllDownWhileActive(t *testing.T) {
	p := newPauser()
	down := func(d time.Duration) pauseInputs {
		in := healthy(t0.Add(d), true)
		in.anyUp = false
		return in
	}
	if got, _ := p.decide(healthy(t0.Add(-time.Second), true)); got != model.PauseNone {
		t.Fatalf("healthy: got %q", got)
	}
	for _, d := range []time.Duration{0, 5 * time.Second, 9900 * time.Millisecond} {
		if got, _ := p.decide(down(d)); got != model.PauseNone {
			t.Fatalf("down for %v: got %q, want keep running", d, got)
		}
	}
	if got, _ := p.decide(down(10 * time.Second)); got != model.PauseAllDown {
		t.Fatalf("down for 10 s: got %q", got)
	}
}

func TestPauseAllDownTimerRestartsWhenALinkComesBack(t *testing.T) {
	p := newPauser()
	in := healthy(t0, true)
	in.anyUp = false
	p.decide(in)
	in = healthy(t0.Add(8*time.Second), true)
	in.anyUp, in.anyLimited = false, true
	p.decide(in)
	in = healthy(t0.Add(9*time.Second), true)
	in.anyUp = false
	p.decide(in)
	in.now = t0.Add(18 * time.Second)
	if got, _ := p.decide(in); got != model.PauseNone {
		t.Fatalf("9 s down since the Limited round: got %q", got)
	}
	in.now = t0.Add(19 * time.Second)
	if got, _ := p.decide(in); got != model.PauseAllDown {
		t.Fatalf("10 s down: got %q", got)
	}
}

func TestPauseAllDownResumeNeedsUpForFiveSeconds(t *testing.T) {
	p := newPauser()
	in := healthy(t0, true)
	in.anyUp = false
	p.decide(in)
	in.now = t0.Add(10 * time.Second)
	if got, _ := p.decide(in); got != model.PauseAllDown {
		t.Fatalf("got %q", got)
	}
	p.set(model.PauseAllDown, "")

	limited := healthy(t0.Add(20*time.Second), false)
	limited.anyUp, limited.anyLimited = false, true
	if got, _ := p.decide(limited); got != model.PauseAllDown {
		t.Fatalf("only Limited: got %q, want all-down until a source is Up", got)
	}
	up := t0.Add(30 * time.Second)
	for _, d := range []time.Duration{0, 4 * time.Second} {
		if got, _ := p.decide(healthy(up.Add(d), false)); got != model.PauseAllDown {
			t.Fatalf("Up for %v: got %q", d, got)
		}
	}
	if got, _ := p.decide(healthy(up.Add(5*time.Second), false)); got != model.PauseNone {
		t.Fatalf("Up for 5 s: got %q", got)
	}
}

func TestPauseStartingUntilASourceLeavesProbing(t *testing.T) {
	p := newPauser()
	in := healthy(t0, false)
	in.anyUp, in.anyProbing = false, true
	if got, _ := p.decide(in); got != model.PauseStarting {
		t.Fatalf("probing: got %q", got)
	}
	p.set(model.PauseStarting, "")
	// Probing done, everything Down: still "starting" until 10 s without a
	// usable source, then all-down.
	in.anyProbing = false
	in.now = t0.Add(3 * time.Second)
	if got, _ := p.decide(in); got != model.PauseStarting {
		t.Fatalf("down 3 s: got %q", got)
	}
	in.now = t0.Add(10 * time.Second)
	if got, _ := p.decide(in); got != model.PauseAllDown {
		t.Fatalf("down 10 s: got %q", got)
	}

	// A Limited source is enough to start (spec 7 step 1).
	p = newPauser()
	in = healthy(t0, false)
	in.anyUp, in.anyLimited = false, true
	if got, _ := p.decide(in); got != model.PauseNone {
		t.Fatalf("limited at start: got %q", got)
	}
}

func TestPauseErrorBackoff(t *testing.T) {
	p := newPauser()
	p.fail(t0, failQuick, errors.New("boom"))
	got, detail := p.decide(healthy(t0.Add(4*time.Second), false))
	if got != model.PauseError || detail != "boom" {
		t.Fatalf("got %q (%q)", got, detail)
	}
	if got, _ := p.decide(healthy(t0.Add(5*time.Second), false)); got != model.PauseNone {
		t.Fatalf("after 5 s: got %q", got)
	}
	p.fail(t0.Add(5*time.Second), failQuick, errors.New("again"))
	if got, _ := p.decide(healthy(t0.Add(14*time.Second), false)); got != model.PauseError {
		t.Fatalf("second failure backs off 10 s: got %q", got)
	}
	if got, _ := p.decide(healthy(t0.Add(15*time.Second), false)); got != model.PauseNone {
		t.Fatalf("after 10 s: got %q", got)
	}
	p.fail(t0.Add(15*time.Second), failQuick, errors.New("third"))
	p.clearError()
	if got, _ := p.decide(healthy(t0.Add(16*time.Second), false)); got != model.PauseNone {
		t.Fatalf("after clearError: got %q", got)
	}
}

// failures fails n times with kind, each time as soon as the wait is over,
// and returns the waits.
func failures(p *pauser, now time.Time, kind failKind, n int) []time.Duration {
	var waits []time.Duration
	for range n {
		p.fail(now, kind, errors.New("x"))
		waits = append(waits, p.errUntil.Sub(now))
		now = p.errUntil
	}
	return waits
}

func TestPauseErrorBackoffPerKind(t *testing.T) {
	s, m := time.Second, time.Minute
	cases := []struct {
		name string
		kind failKind
		want []time.Duration
	}{
		// Nothing was touched: look again soon, such as after `fespeed run`.
		{"quick", failQuick, []time.Duration{5 * s, 10 * s, 20 * s, 40 * s, 60 * s, 60 * s}},
		// Every attempt costs Plug and Play a device: from a minute to half an hour.
		{"adapter", failAdapter, []time.Duration{m, 2 * m, 4 * m, 8 * m, 16 * m, 30 * m, 30 * m}},
		// A broken connection comes back quickly, a persistent fault slows down.
		{"running", failRunning, []time.Duration{5 * s, 10 * s, 20 * s, 40 * s, 80 * s, 160 * s, 320 * s, 640 * s, 1280 * s, 30 * m, 30 * m}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := failures(newPauser(), t0, c.kind, len(c.want)); !slices.Equal(got, c.want) {
				t.Fatalf("waits\n got %v\nwant %v", got, c.want)
			}
		})
	}
}

func TestPauseAdapterFailureNeverWaitsLessThanAMinute(t *testing.T) {
	p := newPauser()
	failures(p, t0, failQuick, 2) // the backoff stands at 10 s
	if got := failures(p, t0.Add(20*time.Second), failAdapter, 1)[0]; got != time.Minute {
		t.Fatalf("wait %v after switching to an adapter failure, want 1 min", got)
	}
}

func TestPauseBackoffStartsOverAfterAStableRun(t *testing.T) {
	p := newPauser()
	failures(p, t0, failAdapter, 4)
	now := p.errUntil
	p.started(now)
	now = now.Add(errorStable)
	if got := failures(p, now, failAdapter, 1)[0]; got != time.Minute {
		t.Fatalf("wait %v after a stable run, want 1 min", got)
	}
}

func TestPauseDriverStopsAfterThreeFailures(t *testing.T) {
	p := newPauser()
	waits := failures(p, t0, failDriver, 2)
	if want := []time.Duration{time.Minute, 2 * time.Minute}; !slices.Equal(waits, want) {
		t.Fatalf("waits %v, want %v", waits, want)
	}
	if got, _ := p.decide(healthy(p.errUntil, false)); got != model.PauseNone {
		t.Fatalf("after two failures: got %q, want one more attempt", got)
	}
	last := p.errUntil
	p.fail(last, failDriver, errors.New("no match"))
	for _, d := range []time.Duration{0, time.Hour, 72 * time.Hour} {
		if got, detail := p.decide(healthy(last.Add(d), false)); got != model.PauseDriver || detail != "" {
			t.Fatalf("%v after the third failure: got %q (%q), want %q", d, got, detail, model.PauseDriver)
		}
	}
	p.clearError()
	if got, _ := p.decide(healthy(last.Add(time.Hour), false)); got != model.PauseNone {
		t.Fatalf("the user asked again: got %q", got)
	}
	// The count starts over too: one more failure is not the end.
	p.fail(last.Add(time.Hour), failDriver, errors.New("no match"))
	if got, _ := p.decide(healthy(last.Add(time.Hour), false)); got != model.PauseError {
		t.Fatalf("first failure of a new series: got %q", got)
	}
}

func TestPauseDriverCountsOnlyFailuresInARow(t *testing.T) {
	for _, other := range []struct {
		name  string
		event func(p *pauser, now time.Time)
	}{
		{"another failure", func(p *pauser, now time.Time) { p.fail(now, failAdapter, errors.New("busy")) }},
		{"a start", func(p *pauser, now time.Time) { p.started(now) }},
	} {
		t.Run(other.name, func(t *testing.T) {
			p := newPauser()
			failures(p, t0, failDriver, 2)
			other.event(p, p.errUntil)
			now := t0.Add(time.Hour)
			failures(p, now, failDriver, 2)
			if got, _ := p.decide(healthy(p.errUntil, false)); got != model.PauseNone {
				t.Fatalf("got %q, want the retries to go on", got)
			}
		})
	}
}
