package engine

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/balancer"
	"github.com/flopsy2iqq/fespeed/internal/config"
	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

// pumpMeasured handles loop messages until no speed measurement of the
// listed sources is running.
func (te *testEngine) pumpMeasured(t *testing.T, ids ...model.LinkID) {
	t.Helper()
	for range 50 {
		busy := false
		for _, id := range ids {
			if rt := te.rts[id]; rt != nil && rt.measuring {
				busy = true
			}
		}
		if !busy {
			return
		}
		te.pump(t)
	}
	t.Fatal("speed measurements did not finish")
}

// measureCount returns the number of measurements started through id.
func measureCount(f *fakeOS, id model.LinkID) int {
	n := 0
	for _, c := range f.measureCalls() {
		if c.link.ID == id {
			n++
		}
	}
	return n
}

// wantMeasures checks that exactly n measurements of id were started. A
// start is visible at once in the runtime; the fake sees the call when its
// goroutine runs, so the count is awaited.
func (te *testEngine) wantMeasures(t *testing.T, id model.LinkID, n int, what string) {
	t.Helper()
	waitFor(t, func() bool { return measureCount(te.os, id) >= n }, what)
	if got := measureCount(te.os, id); got != n {
		t.Fatalf("%s: %d measurements of %s, want %d", what, got, id, n)
	}
}

// wantNoNewMeasure checks that no measurement of id started after the one
// that started at last.
func (te *testEngine) wantNoNewMeasure(t *testing.T, id model.LinkID, last time.Time, what string) {
	t.Helper()
	if rt := te.rts[id]; !rt.lastMeasure.Equal(last) {
		t.Fatalf("%s: a measurement of %s started at %v, want none after %v", what, id, rt.lastMeasure, last)
	}
}

// wantStartedNow checks that a measurement of id started at the current
// time and is running.
func (te *testEngine) wantStartedNow(t *testing.T, id model.LinkID, what string) {
	t.Helper()
	if rt := te.rts[id]; !rt.measuring || !rt.lastMeasure.Equal(te.clk.Now()) {
		t.Fatalf("%s: no measurement of %s started (running %v, last start %v)", what, id, rt.measuring, rt.lastMeasure)
	}
}

// fixedSpeed answers every measurement through a source with its rate.
func fixedSpeed(rates map[model.LinkID]float64) func(context.Context, dialer.Link) (float64, error) {
	return func(_ context.Context, l dialer.Link) (float64, error) {
		if r, ok := rates[l.ID]; ok {
			return r, nil
		}
		return 0, errors.New("no rate")
	}
}

func dlRequest() balancer.Request {
	return balancer.Request{
		Proto: model.ProtoTCP,
		Src:   netip.MustParseAddrPort("172.19.0.1:50000"),
		Dst:   netip.MustParseAddrPort("203.0.113.10:443"),
		Class: model.ClassBulk,
		Host:  "www.dl.example",
		Key:   "dl.example",
	}
}

// TestSpeedMeasuredWhenSourceComesUp is the reported cold start: Ethernet
// (primary, about 5 Mbit/s) and a phone (about 40 Mbit/s) both start at the
// 5 Mbit/s floor. Each source is measured as it comes Up, and the first
// download goes to the phone.
func TestSpeedMeasuredWhenSourceComesUp(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo())
	f.setMeasure(fixedSpeed(map[model.LinkID]float64{guidEth: 4.2e6, guidPhone: 40e6}))
	var logs lockedBuffer
	te := newTest(t, f, Options{
		ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false)),
		Log:        slog.New(slog.NewTextHandler(&logs, nil)),
	})
	te.start(t)
	te.pumpMeasured(t, guidEth, guidPhone)

	calls := f.measureCalls()
	if len(calls) != 2 {
		t.Fatalf("measurements %+v, want one per source", calls)
	}
	for _, c := range calls {
		want := te.rts[c.link.ID].link
		if c.link != want || c.maxBytes != 4<<20 || c.maxTime != 5*time.Second {
			t.Errorf("measurement %+v, want 4 MiB within 5 s through %+v", c, want)
		}
	}
	if got := te.stats.Link(guidPhone).CapRx; got != 40e6 {
		t.Errorf("phone CapRx %v, want the measured 40e6", got)
	}
	if got := te.stats.Link(guidEth).CapRx; got != 4.2e6 {
		t.Errorf("Ethernet CapRx %v, want the measured 4.2e6", got)
	}
	if d := te.bal.Choose(dlRequest()); d.Link != guidPhone {
		t.Errorf("first download: got %+v, want the phone %q", d, guidPhone)
	}
	out := logs.String()
	if !strings.Contains(out, `level=INFO msg="source speed measured"`) || !strings.Contains(out, `alias="Ethernet 5"`) || !strings.Contains(out, "mbps=40") {
		t.Errorf("log lacks the phone's measurement at info:\n%s", out)
	}
}

// TestSpeedMeasuredAgainAfterDown: a source that comes back Up from Down is
// measured again at once; one that comes back from Limited is not.
func TestSpeedMeasuredAgainAfterDown(t *testing.T) {
	f := newFakeOS(ethInfo())
	f.setMeasure(fixedSpeed(map[model.LinkID]float64{guidEth: 20e6}))
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	te.pumpMeasured(t, guidEth)
	te.wantMeasures(t, guidEth, 1, "after the start")
	rt := te.rts[guidEth]
	first := rt.lastMeasure

	// Up -> Limited -> Up: foreign targets lost while the HTTPS check fails.
	te.handleMsg(httpsMsg{id: guidEth, gen: rt.sess.gen})
	for range 3 {
		te.clk.Add(time.Second)
		te.round(t, guidEth, model.RoundRUOnly)
	}
	if st := rt.m.State(); st != model.StateLimited {
		t.Fatalf("state %v, want limited", st)
	}
	for range 5 {
		te.clk.Add(time.Second)
		te.round(t, guidEth, model.RoundBoth)
	}
	if st := rt.m.State(); st != model.StateUp {
		t.Fatalf("state %v, want up", st)
	}
	te.tick()
	te.wantNoNewMeasure(t, guidEth, first, "after Limited -> Up")

	// Up -> Down -> Up, after the flap gap.
	te.clk.Add(measureFlapGap)
	for range 3 {
		te.clk.Add(time.Second)
		te.round(t, guidEth, model.RoundNone)
	}
	if st := rt.m.State(); st != model.StateDown {
		t.Fatalf("state %v, want down", st)
	}
	for range 5 {
		te.clk.Add(time.Second)
		te.round(t, guidEth, model.RoundBoth)
	}
	if st := rt.m.State(); st != model.StateUp {
		t.Fatalf("state %v, want up", st)
	}
	te.wantStartedNow(t, guidEth, "Down -> Up")
	te.wantMeasures(t, guidEth, 2, "after Down -> Up")
	te.pumpMeasured(t, guidEth)
}

// TestSpeedRemeasuredEvery30MinutesWhileIdle: while a source stays Up it is
// measured again at most every 30 minutes, and only while it receives less
// than 1 Mbit/s over 3 s.
func TestSpeedRemeasuredEvery30MinutesWhileIdle(t *testing.T) {
	f := newFakeOS(ethInfo())
	f.setMeasure(fixedSpeed(map[model.LinkID]float64{guidEth: 20e6}))
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	te.pumpMeasured(t, guidEth)
	te.wantMeasures(t, guidEth, 1, "after the start")
	first := te.rts[guidEth].lastMeasure

	te.clk.Add(30*time.Minute - 2*time.Second)
	te.tick()
	te.wantNoNewMeasure(t, guidEth, first, "before 30 minutes passed")
	te.clk.Add(2 * time.Second)
	te.tick()
	te.wantStartedNow(t, guidEth, "30 idle minutes")
	te.wantMeasures(t, guidEth, 2, "after 30 idle minutes")
	te.pumpMeasured(t, guidEth)
	second := te.rts[guidEth].lastMeasure

	// Busy at the next due time: 1 Mbit/s over 3 s is not idle.
	fl := te.stats.StartFlow(flowMeta(guidEth, model.ClassBulk))
	defer fl.End()
	te.clk.Add(30*time.Minute - 3*time.Second)
	te.tick()
	for range 3 {
		te.clk.Add(time.Second)
		fl.AddRx(125000)
		te.tick()
	}
	if rx := te.stats.Link(guidEth).Rx3; rx < measureIdleBps {
		t.Fatalf("setup: Rx3 %v, want at least 1 Mbit/s", rx)
	}
	te.wantNoNewMeasure(t, guidEth, second, "while receiving 1 Mbit/s")
	// Idle again: measured at once.
	te.clk.Add(time.Second)
	te.tick()
	te.wantStartedNow(t, guidEth, "idle again")
	te.wantMeasures(t, guidEth, 3, "once idle")
	te.pumpMeasured(t, guidEth)
}

// TestSpeedMeasurementAtMostOnePerSource: a measurement still running
// blocks the next one, both on a new Up and when 30 minutes passed.
func TestSpeedMeasurementAtMostOnePerSource(t *testing.T) {
	f := newFakeOS(ethInfo())
	free, release := release(t)
	f.setMeasure(func(ctx context.Context, _ dialer.Link) (float64, error) {
		select {
		case <-free:
			return 30e6, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	})
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	te.wantMeasures(t, guidEth, 1, "the first measurement")
	rt := te.rts[guidEth]
	first := rt.lastMeasure

	for range 3 {
		te.clk.Add(time.Second)
		te.round(t, guidEth, model.RoundNone)
	}
	for range 5 {
		te.clk.Add(time.Second)
		te.round(t, guidEth, model.RoundBoth)
	}
	if st := rt.m.State(); st != model.StateUp {
		t.Fatalf("state %v, want up again", st)
	}
	te.wantNoNewMeasure(t, guidEth, first, "Down -> Up while one runs")
	te.clk.Add(31 * time.Minute)
	te.tick()
	te.wantNoNewMeasure(t, guidEth, first, "31 minutes later while one runs")

	release()
	te.pumpMeasured(t, guidEth)
	if got := te.stats.Link(guidEth).CapRx; got != 30e6 {
		t.Fatalf("CapRx %v, want the measured 30e6", got)
	}
	te.wantMeasures(t, guidEth, 1, "while one ran")
	te.tick()
	te.wantStartedNow(t, guidEth, "the first finished 31 minutes after its start")
	te.wantMeasures(t, guidEth, 2, "once the first finished")
}

// TestSpeedMeasurementEndsWithTheSession: unplugging the source cancels its
// measurement; when it comes back it is measured afresh.
func TestSpeedMeasurementEndsWithTheSession(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo())
	cancelled := make(chan model.LinkID, 4)
	f.setMeasure(func(ctx context.Context, l dialer.Link) (float64, error) {
		<-ctx.Done()
		cancelled <- l.ID
		return 0, ctx.Err()
	})
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false))})
	te.start(t)
	te.wantMeasures(t, guidPhone, 1, "the phone's measurement")
	oldGen := te.rts[guidPhone].sess.gen

	f.setInfos(ethInfo()) // phone unplugged
	te.refreshLinks()
	te.settle()
	select {
	case id := <-cancelled:
		if id != guidPhone {
			t.Fatalf("cancelled the measurement of %s, want the phone", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the phone's measurement was not cancelled with its session")
	}

	f.setMeasure(fixedSpeed(map[model.LinkID]float64{guidPhone: 35e6}))
	f.setInfos(ethInfo(), phoneInfo())
	te.refreshLinks()
	te.settle()
	te.pumpBursts(t)
	te.wantMeasures(t, guidPhone, 2, "after the phone came back")
	te.pumpMeasured(t, guidPhone)
	if got := te.stats.Link(guidPhone).CapRx; got != 35e6 {
		t.Fatalf("phone CapRx %v, want 35e6", got)
	}

	// A late result of the old session is ignored.
	te.handleMsg(measureMsg{id: guidPhone, gen: oldGen, bps: 90e6})
	if got := te.stats.Link(guidPhone).CapRx; got != 35e6 {
		t.Fatalf("phone CapRx %v after a stale result, want 35e6", got)
	}
}

// TestSpeedMeasurementFailureKeepsEstimate: a failed measurement leaves the
// estimate alone and is retried only after 30 minutes.
func TestSpeedMeasurementFailureKeepsEstimate(t *testing.T) {
	f := newFakeOS(ethInfo())
	f.setMeasure(func(context.Context, dialer.Link) (float64, error) { return 0, errors.New("mirror unreachable") })
	var logs lockedBuffer
	te := newTest(t, f, Options{
		ConfigPath: writeConfig(t, src(guidEth, true)),
		Log:        slog.New(slog.NewTextHandler(&logs, nil)),
	})
	te.start(t)
	te.pumpMeasured(t, guidEth)
	te.wantMeasures(t, guidEth, 1, "after the start")
	if got := te.stats.Link(guidEth).CapRx; got != 1e6 {
		t.Fatalf("CapRx %v after a failed measurement, want the 1e6 floor", got)
	}
	if out := logs.String(); !strings.Contains(out, `msg="source speed measurement failed"`) || !strings.Contains(out, "mirror unreachable") {
		t.Errorf("the failure is not logged:\n%s", out)
	}
	first := te.rts[guidEth].lastMeasure
	te.clk.Add(time.Minute)
	te.tick()
	te.wantNoNewMeasure(t, guidEth, first, "a minute after a failure")
	te.clk.Add(29 * time.Minute)
	te.tick()
	te.wantStartedNow(t, guidEth, "30 minutes after a failure")
	te.wantMeasures(t, guidEth, 2, "30 minutes after a failure")
	te.pumpMeasured(t, guidEth)
}

// TestColdStartBindsOnlyAfterTheMeasurements is the user's cold start in
// Stable mode: Ethernet (first in the config, so primary, about 5 Mbit/s)
// and a phone (about 40 Mbit/s). Until the phone's measurement ends both sit
// at the 5 Mbit/s floor, so a download goes to the primary by the tie-break.
// It is not bound there: the next flow of the site goes to the phone once
// the phone is measured, and binds to it.
func TestColdStartBindsOnlyAfterTheMeasurements(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo())
	free, release := release(t)
	f.setMeasure(func(ctx context.Context, l dialer.Link) (float64, error) {
		if l.ID == guidEth {
			return 4.2e6, nil
		}
		select {
		case <-free:
			return 40e6, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	})
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false))})
	te.start(t)
	te.pumpMeasured(t, guidEth)
	if m := te.bal.Mode(); m != model.ModeStable {
		t.Fatalf("setup: mode %v, want stable", m)
	}
	if !te.rts[guidPhone].measuring {
		t.Fatal("setup: the phone's measurement is not running")
	}
	dl := dlRequest()

	if d := te.bal.Choose(dl); d.Link != guidEth {
		t.Fatalf("before the phone is measured: got %+v, want the primary %q", d, guidEth)
	}
	te.bal.Confirm(dl.Key, dl.Host, guidEth, dl.Dst.Addr(), 20*time.Millisecond)
	if d := te.bal.Choose(dl); d.Reason == balancer.ReasonBinding {
		t.Fatalf("the site was bound while the phone is measured: %+v", d)
	}

	release()
	te.pumpMeasured(t, guidPhone)
	d := te.bal.Choose(dl)
	if d.Link != guidPhone || d.Reason != balancer.ReasonBulk {
		t.Fatalf("after the measurements: got %+v, want the phone %q by bulk", d, guidPhone)
	}
	te.bal.Confirm(dl.Key, dl.Host, guidPhone, dl.Dst.Addr(), 60*time.Millisecond)
	if d := te.bal.Choose(dl); d.Link != guidPhone || d.Reason != balancer.ReasonBinding {
		t.Errorf("after the measurements: got %+v, want the binding to the phone %q", d, guidPhone)
	}
}

// TestSpeedMeasuredAfterAddressChangeViaLimited: a new session (here a new
// address) starts the measurement history over. A new address that comes Up
// through Limited is not an Up from Probing or Down, so it is measured by
// the periodic rule on the next tick, not 30 minutes after the measurement
// of the old address started.
func TestSpeedMeasuredAfterAddressChangeViaLimited(t *testing.T) {
	f := newFakeOS(ethInfo())
	f.setMeasure(fixedSpeed(map[model.LinkID]float64{guidEth: 20e6}))
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	te.pumpMeasured(t, guidEth)
	te.wantMeasures(t, guidEth, 1, "after the start")

	te.clk.Add(time.Minute)
	f.mu.Lock()
	f.burst[guidEth] = []model.RoundOutcome{model.RoundRUOnly, model.RoundRUOnly, model.RoundRUOnly}
	f.mu.Unlock()
	moved := ethInfo()
	moved.IPv4 = netip.MustParseAddr("192.168.1.11")
	f.setInfos(moved)
	te.refreshLinks()
	te.settle()
	te.pumpBursts(t)
	rt := te.rts[guidEth]
	if st := rt.m.State(); st != model.StateLimited || rt.link.IPv4 != moved.IPv4 {
		t.Fatalf("setup: state %v via %v, want limited via %v", st, rt.link.IPv4, moved.IPv4)
	}
	for range 5 {
		te.clk.Add(time.Second)
		te.round(t, guidEth, model.RoundBoth)
	}
	if st := rt.m.State(); st != model.StateUp {
		t.Fatalf("setup: state %v, want up", st)
	}
	te.tick()
	te.wantStartedNow(t, guidEth, "the new address came Up via Limited")
	te.wantMeasures(t, guidEth, 2, "after the address change")
	if got := f.measureCalls()[1].link.IPv4; got != moved.IPv4 {
		t.Errorf("measured through %v, want the new address %v", got, moved.IPv4)
	}
	te.pumpMeasured(t, guidEth)
}

// TestSpeedNotRemeasuredUnderAGameOrCall: a game or a call receives far less
// than 1 Mbit/s, so the link counts as idle, but a 5 s download at full speed
// would fill the queue its packets wait in (the reason S is not explored
// while it carries sensitive flows). The periodic measurement waits until no
// sensitive flow of the source received anything for 5 s; an idle socket of
// a messenger does not hold it back.
func TestSpeedNotRemeasuredUnderAGameOrCall(t *testing.T) {
	f := newFakeOS(ethInfo())
	f.setMeasure(fixedSpeed(map[model.LinkID]float64{guidEth: 20e6}))
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	te.pumpMeasured(t, guidEth)
	te.wantMeasures(t, guidEth, 1, "after the start")
	first := te.rts[guidEth].lastMeasure

	game := te.stats.StartFlow(flowMeta(guidEth, model.ClassSensitive))
	defer game.End()
	messenger := te.stats.StartFlow(flowMeta(guidEth, model.ClassSensitive))
	defer messenger.End()
	te.clk.Add(30*time.Minute - 5*time.Second)
	te.tick()
	for range 10 {
		te.clk.Add(time.Second)
		game.AddRx(12500) // 100 kbit/s
		te.tick()
	}
	if rates := te.stats.Link(guidEth); rates.Rx3 >= measureIdleBps || rates.ActiveSensitive != 1 {
		t.Fatalf("setup: Rx3 %v, %d active sensitive flows; want an idle link with a game", rates.Rx3, rates.ActiveSensitive)
	}
	te.wantNoNewMeasure(t, guidEth, first, "while a game receives 100 kbit/s")

	// The game stops; the messenger's socket stays open. The game's last
	// bytes were counted by the tick at T, so the flow is quiet at T+5 s.
	for range 4 {
		te.clk.Add(time.Second)
		te.tick()
		te.wantNoNewMeasure(t, guidEth, first, "within 5 s of the game's last packet")
	}
	te.clk.Add(time.Second)
	te.tick()
	te.wantStartedNow(t, guidEth, "once the game is quiet")
	te.wantMeasures(t, guidEth, 2, "once the game is quiet")
	te.pumpMeasured(t, guidEth)
}

func TestNoSpeedMeasurementWhilePowerOff(t *testing.T) {
	f := newFakeOS(ethInfo())
	f.setMeasure(fixedSpeed(map[model.LinkID]float64{guidEth: 4.2e6}))
	path := writeConfig(t, src(guidEth, true))
	if _, err := config.NewStore(path).Update(func(c *config.Config) error { c.Power = false; return nil }); err != nil {
		t.Fatal(err)
	}
	te := newTest(t, f, Options{ConfigPath: path, Persist: true}) // run mode forces power on
	te.start(t)
	for range 3 {
		te.clk.Add(time.Minute)
		te.tick()
	}
	if rt := te.rts[guidEth]; rt.measuring || !rt.lastMeasure.IsZero() {
		t.Fatalf("a measurement started while fespeed is off (running %v, last %v)", rt.measuring, rt.lastMeasure)
	}
}

func TestFlappingSourceIsNotMeasuredOnEveryFlap(t *testing.T) {
	f := newFakeOS(ethInfo())
	f.setMeasure(fixedSpeed(map[model.LinkID]float64{guidEth: 4.2e6}))
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	te.pumpMeasured(t, guidEth)
	te.wantMeasures(t, guidEth, 1, "first Up")
	rt := te.rts[guidEth]
	first := rt.lastMeasure

	// Up -> Down -> Up within the flap gap.
	for range 3 {
		te.clk.Add(time.Second)
		te.round(t, guidEth, model.RoundNone)
	}
	if st := rt.m.State(); st != model.StateDown {
		t.Fatalf("state %v, want down", st)
	}
	for range 5 {
		te.clk.Add(time.Second)
		te.round(t, guidEth, model.RoundBoth)
	}
	if st := rt.m.State(); st != model.StateUp {
		t.Fatalf("state %v, want up", st)
	}
	te.wantNoNewMeasure(t, guidEth, first, "Down -> Up within the flap gap")
}

// TestCollapsedCapacityIsMeasuredAgain: a source measured at 40 Mbit/s whose
// estimate fell below half of that is measured again once idle, after
// collapseGap, instead of waiting measureEvery.
func TestCollapsedCapacityIsMeasuredAgain(t *testing.T) {
	te, first := collapsedEth(t, fixedSpeed(map[model.LinkID]float64{guidEth: 40e6}))
	te.clk.Add(collapseGap)
	te.tick()
	te.wantStartedNow(t, guidEth, "collapsed estimate after collapseGap")
	if !te.rts[guidEth].lastMeasure.After(first) {
		t.Fatal("no new measurement")
	}
}

// collapsedEth starts a test with one Up source measured at 40 Mbit/s by
// measure's first answer whose estimate then collapsed to 8 Mbit/s (a lasting
// queue at that rate). The source is idle again, within collapseGap of that
// measurement; it returns when the measurement started.
func collapsedEth(t *testing.T, measure func(context.Context, dialer.Link) (float64, error)) (*testEngine, time.Time) {
	t.Helper()
	f := newFakeOS(ethInfo())
	f.setMeasure(measure)
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	te.pumpMeasured(t, guidEth)
	te.wantMeasures(t, guidEth, 1, "first Up")
	first := te.rts[guidEth].lastMeasure

	fl := te.stats.StartFlow(flowMeta(guidEth, model.ClassBulk))
	for range 12 {
		te.clk.Add(time.Second)
		fl.AddRx(1e6)
		te.tick()
	}
	te.stats.Saturated(guidEth, true)
	fl.End()
	if got := te.stats.Link(guidEth).CapRx; got > 10e6 {
		t.Fatalf("setup: capacity %.4g, want it collapsed to about 8e6", got)
	}
	// Idle, but within collapseGap of the first measurement: no new one yet.
	for range 4 {
		te.clk.Add(time.Second)
		te.tick()
	}
	te.wantNoNewMeasure(t, guidEth, first, "within collapseGap")
	return te, first
}

// TestCollapsedCapacityFailedMeasureWaitsCollapseGap: a measurement started
// for a collapsed estimate that fails leaves the estimate low; the next try
// waits collapseGap again instead of starting on the next tick.
func TestCollapsedCapacityFailedMeasureWaitsCollapseGap(t *testing.T) {
	var calls atomic.Int32
	te, _ := collapsedEth(t, func(context.Context, dialer.Link) (float64, error) {
		if calls.Add(1) == 1 {
			return 40e6, nil
		}
		return 0, errors.New("mirror unreachable")
	})
	te.clk.Add(collapseGap)
	te.tick()
	te.wantStartedNow(t, guidEth, "collapsed estimate after collapseGap")
	failed := te.rts[guidEth].lastMeasure
	te.pumpMeasured(t, guidEth)
	for range 10 {
		te.clk.Add(time.Second)
		te.tick()
		te.wantNoNewMeasure(t, guidEth, failed, "within collapseGap of the failed measurement")
	}
	te.clk.Add(collapseGap)
	te.tick()
	te.wantStartedNow(t, guidEth, "collapseGap after the failed measurement")
}

// TestCollapsedCapacityNotMeasuredWhileOffOrSensitive: the measurement of a
// collapsed estimate keeps the rules of every repeated measurement: none
// while fespeed is switched off or a sensitive flow on the source is active.
func TestCollapsedCapacityNotMeasuredWhileOffOrSensitive(t *testing.T) {
	t.Run("power off", func(t *testing.T) {
		te, first := collapsedEth(t, fixedSpeed(map[model.LinkID]float64{guidEth: 40e6}))
		if _, err := te.updateConfig(func(c *config.Config) error { c.Power = false; return nil }); err != nil {
			t.Fatal(err)
		}
		te.clk.Add(collapseGap)
		te.tick()
		te.wantNoNewMeasure(t, guidEth, first, "power off")
	})
	t.Run("sensitive flow", func(t *testing.T) {
		te, first := collapsedEth(t, fixedSpeed(map[model.LinkID]float64{guidEth: 40e6}))
		game := te.stats.StartFlow(flowMeta(guidEth, model.ClassSensitive))
		defer game.End()
		te.clk.Add(collapseGap)
		game.AddRx(4096)
		te.tick()
		te.wantNoNewMeasure(t, guidEth, first, "active sensitive flow")
	})
}

// TestPhoneStaysAheadOfTheCable reproduces the field report: the phone,
// measured at 15 Mbit/s, carries a Steam download whose rate sags under a
// lasting LTE queue (12, 9, 6, 4, 3 Mbit/s) while the cable runs at its
// 5 Mbit/s. Following the sag sank the phone's estimate below the cable's,
// every new download connection went to the cable, and the idle phone never
// got traffic back. The estimate must stay near the recent peak.
func TestPhoneStaysAheadOfTheCable(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo())
	f.setMeasure(fixedSpeed(map[model.LinkID]float64{guidEth: 5e6, guidPhone: 15e6}))
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false))})
	te.start(t)
	te.pumpMeasured(t, guidEth, guidPhone)

	phone := te.stats.StartFlow(flowMeta(guidPhone, model.ClassBulk))
	defer phone.End()
	cable := te.stats.StartFlow(flowMeta(guidEth, model.ClassBulk))
	defer cable.End()
	te.roundRTT(t, guidPhone, model.RoundBoth, 40*time.Millisecond)
	for range 5 {
		te.roundRTT(t, guidPhone, model.RoundBoth, 300*time.Millisecond)
	}
	for _, mbit := range []float64{12, 12, 12, 9, 9, 6, 6, 4, 4, 3, 3} {
		te.clk.Add(time.Second)
		phone.AddRx(int(mbit * 1e6 / 8))
		cable.AddRx(5e6 / 8)
		te.tick()
	}
	ph, eth := te.stats.Link(guidPhone).CapRx, te.stats.Link(guidEth).CapRx
	if ph <= eth {
		t.Fatalf("phone capacity %.3g fell to the cable's %.3g", ph, eth)
	}
	phone.End()
	cable.End()
	te.clk.Add(time.Second)
	te.tick()
	if d := te.bal.Choose(dlRequest()); d.Link != guidPhone {
		t.Fatalf("next download went to %s, want the phone (caps %.3g vs %.3g)", d.Link, ph, eth)
	}
}
