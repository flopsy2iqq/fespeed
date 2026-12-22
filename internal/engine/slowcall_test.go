package engine

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// runWatched runs the loop with a short stall time, the way the service
// runs it, and returns a function that stops it and reports the watchdog
// exits seen meanwhile.
func runWatched(t *testing.T, f *fakeOS, te *testEngine) (stop func() []int) {
	t.Helper()
	te.tune.stall = 400 * time.Millisecond
	te.tune.watchdogEvery = 50 * time.Millisecond
	te.tune.tick = 20 * time.Millisecond
	te.tune.callBeat = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- te.Run(ctx) }()
	return func() []int {
		t.Helper()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not return")
		}
		return f.exitCodes()
	}
}

// TestSlowTunOpenKeepsTheLoopBeating: at boot wintun.CreateAdapter can take
// longer than the watchdog's stall time. The loop is waiting, not hung: it
// must keep beating, and interception must start once the adapter is there.
func TestSlowTunOpenKeepsTheLoopBeating(t *testing.T) {
	f, te := twoSources(t, true)
	f.setHook("openTun", func() { time.Sleep(time.Second) }) // over twice the stall
	stop := runWatched(t, f, te)
	waitFor(t, func() bool { return te.Snapshot().Power.Active }, "interception active")
	if got := stop(); len(got) != 0 {
		t.Fatalf("watchdog fired during a slow adapter start: %v", got)
	}
}

// TestSlowAdapterCloseKeepsTheLoopBeating: closing the adapter removes the
// device, the same Plug and Play work that makes CreateAdapter slow at boot.
// A pause that waits for it is waiting, not hung.
func TestSlowAdapterCloseKeepsTheLoopBeating(t *testing.T) {
	f, te := twoSources(t, true)
	stop := runWatched(t, f, te)
	waitFor(t, func() bool { return te.Snapshot().Power.Active }, "interception active")
	f.setHook("devClose", func() { time.Sleep(time.Second) }) // over twice the stall
	if _, err := te.Handle(context.Background(), model.CmdPowerSet, raw(t, model.PowerArgs{On: false})); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return f.count("devClose") == 1 && !te.Snapshot().Power.Active }, "interception stopped")
	if got := stop(); len(got) != 0 {
		t.Fatalf("watchdog fired while the adapter was being removed: %v", got)
	}
}

// TestStuckAdapterCloseHoldsTheNextStart: a close given up after the limit
// goes on by itself; no new adapter is created until it returned.
func TestStuckAdapterCloseHoldsTheNextStart(t *testing.T) {
	f, te := twoSources(t, true)
	te.tune.callLimit = 200 * time.Millisecond
	te.tune.stopWait = 100 * time.Millisecond
	te.start(t)
	if te.ic == nil {
		t.Fatal("interception did not start")
	}
	wait, free := release(t)
	f.setHook("devClose", func() { <-wait })
	te.stopInterception()
	te.settle() // power is on: the loop tries to start again
	if n := f.count("openTun"); n != 1 || te.ic != nil {
		t.Fatalf("openTun called %d times while the adapter is still being closed, interception %v", n, te.ic != nil)
	}
	free()
	f.setHook("devClose", nil)
	waitFor(t, te.calls.adapter.idle, "the close returned")
	te.clk.Add(10 * time.Second) // past the backoff
	te.tick()
	if n := f.count("openTun"); n != 2 || te.ic == nil {
		t.Fatalf("openTun called %d times, interception %v: %+v", n, te.ic != nil, te.Snapshot().Power)
	}
}

// TestSlowFirewallOpenOnQuietTun: wfp.Open waits for BFE at boot. Until the
// capture routes are in place nothing reaches the adapter, so the TUN loops
// cannot beat yet either: their heartbeats are armed with the synthetic
// probe, at the end of the start.
func TestSlowFirewallOpenOnQuietTun(t *testing.T) {
	f, te := twoSources(t, true)
	f.quietTun = true
	f.setHook("openFirewall", func() { time.Sleep(time.Second) })
	stop := runWatched(t, f, te)
	waitFor(t, func() bool { return te.Snapshot().Power.Active }, "interception active")
	time.Sleep(600 * time.Millisecond) // longer than the stall, with traffic now
	if got := stop(); len(got) != 0 {
		t.Fatalf("watchdog fired: %v", got)
	}
}

// TestStuckTunOpenFailsTheStartAndClosesTheLateAdapter: a call that never
// returns is given up after the limit: the start fails with the usual
// backoff, nothing calls into the stuck part of Windows again meanwhile, and
// an adapter that opens after all is closed at once.
func TestStuckTunOpenFailsTheStartAndClosesTheLateAdapter(t *testing.T) {
	f, te := twoSources(t, true)
	te.tune.callLimit = 200 * time.Millisecond
	wait, free := release(t)
	f.setHook("openTun", func() { <-wait })
	te.start(t)
	if te.ic != nil {
		t.Fatal("interception active without an adapter")
	}
	p := te.Snapshot().Power
	if p.Reason != model.PauseError || !strings.Contains(p.Detail, "не удалось создать адаптер fespeed") || !strings.Contains(p.Detail, "не ответила") {
		t.Fatalf("power %+v", p)
	}

	// The retry after the backoff does not call Windows again while the
	// first call hangs.
	te.clk.Add(time.Minute)
	te.tick()
	if n := f.count("openTun"); n != 1 || te.ic != nil {
		t.Fatalf("openTun called %d times, interception %v", n, te.ic != nil)
	}
	if n := f.count("tunCleanup"); n != 1 {
		t.Fatalf("tunCleanup called %d times while the adapter call hangs", n)
	}

	free()
	waitFor(t, func() bool { return f.count("devClose") == 1 }, "the late adapter closed")
	waitFor(t, func() bool {
		select {
		case <-te.kick:
			return true
		default:
			return false
		}
	}, "the loop woken")
	f.setHook("openTun", nil)
	te.clk.Add(time.Minute) // the longest wait while Windows is still busy
	te.tick()
	if te.ic == nil {
		t.Fatalf("not started after the stuck call returned: %+v", te.Snapshot().Power)
	}
}

// TestStuckFirewallOpenStartsWithoutWFP: a WFP session that does not open
// in time is a WFP failure (spec 6.9): interception runs with the
// dns-unprotected warning and retries; a session that opens late is closed.
func TestStuckFirewallOpenStartsWithoutWFP(t *testing.T) {
	f, te := twoSources(t, true)
	te.tune.callLimit = 200 * time.Millisecond
	wait, free := release(t)
	f.setHook("openFirewall", func() { <-wait })
	te.start(t)
	if te.ic == nil || te.ic.fw != nil {
		t.Fatalf("interception %v", te.ic)
	}
	if !hasWarning(te.Snapshot(), model.WarnDNSUnprotected) {
		t.Fatalf("warnings %+v", te.Snapshot().Warnings)
	}
	free()
	waitFor(t, func() bool { return f.count("fwClose") == 1 }, "the late WFP session closed")
	f.setHook("openFirewall", nil)
	te.clk.Add(5 * time.Second)
	te.tick()
	if te.ic.fw == nil || hasWarning(te.Snapshot(), model.WarnDNSUnprotected) {
		t.Fatal("WFP not retried after the stuck call returned")
	}
}

// TestStuckIPv6BlockGivesUpTheSession: a session stuck in a call is handed
// to that call, which closes it when it returns; interception goes on
// without WFP and retries with a new session.
func TestStuckIPv6BlockGivesUpTheSession(t *testing.T) {
	f, te := twoSources(t, true)
	te.tune.callLimit = 200 * time.Millisecond
	wait, free := release(t)
	f.setHook("setIPv6Block", func() { <-wait })
	te.start(t)
	if te.ic == nil || te.ic.fw != nil || !hasWarning(te.Snapshot(), model.WarnDNSUnprotected) {
		t.Fatalf("interception %v, warnings %+v", te.ic, te.Snapshot().Warnings)
	}
	te.stopInterception()
	if n := f.count("fwClose"); n != 0 {
		t.Fatalf("teardown closed a session busy in a call (%d)", n)
	}
	free()
	waitFor(t, func() bool { return f.count("fwClose") == 1 }, "the late call closing its session")
}

// TestStuckCaptureRoutesGiveTheAdapterToTheLateCall: the adapter is closed
// by the stuck call once it returns, not by the rollback, which would wait
// for it.
func TestStuckCaptureRoutesGiveTheAdapterToTheLateCall(t *testing.T) {
	f, te := twoSources(t, true)
	te.tune.callLimit = 200 * time.Millisecond
	te.tune.stopWait = 100 * time.Millisecond
	wait, free := release(t)
	f.setHook("addCaptureRoutes", func() { <-wait })
	te.start(t)
	p := te.Snapshot().Power
	if te.ic != nil || p.Reason != model.PauseError || !strings.Contains(p.Detail, "не удалось добавить маршруты перехвата") {
		t.Fatalf("power %+v", p)
	}
	if n := f.count("devClose"); n != 0 {
		t.Fatalf("rollback closed the adapter under the stuck call (%d)", n)
	}
	if n := f.count("removeCaptureRoutes"); n != 0 {
		t.Fatalf("removed routes that were never added (%d)", n)
	}
	free()
	waitFor(t, func() bool { return f.count("devClose") == 1 }, "the late call closing the adapter")
}

// TestStuckMulticastAndDNSFlushOnlyWarn: the multicast routes and the DNS
// cache flush are not needed for interception: a stuck call is given up,
// and is not called again while it hangs.
func TestStuckMulticastAndDNSFlushOnlyWarn(t *testing.T) {
	f, te := twoSources(t, true)
	te.tune.callLimit = 200 * time.Millisecond
	wait, free := release(t)
	f.setHook("setMulticast:0x1000", func() { <-wait })
	f.setHook("flushDNS", func() { <-wait })
	te.start(t)
	if te.ic == nil {
		t.Fatalf("interception did not start: %+v", te.Snapshot().Power)
	}
	te.clk.Add(5 * time.Second)
	te.tick()
	if n := f.count("setMulticast:0x1000"); n != 1 {
		t.Fatalf("multicast routes set %d times while the call hangs", n)
	}
	te.stopInterception()
	if n := f.count("flushDNS"); n != 1 {
		t.Fatalf("DNS flushed %d times while the call hangs", n)
	}
	if got := interceptCalls(f.callList()); !slices.Contains(got, "devClose") {
		t.Fatalf("teardown incomplete: %v", got)
	}
	free()
	f.setHook("setMulticast:0x1000", nil)
	f.setHook("flushDNS", nil)
	waitFor(t, func() bool { return te.calls.multicast.idle() && te.calls.dns.idle() }, "the stuck calls returned")
	te.clk.Add(10 * time.Second)
	te.tick()
	if te.ic == nil || f.count("setMulticast:0x1000") != 2 {
		t.Fatalf("interception %v, multicast calls %d", te.ic != nil, f.count("setMulticast:0x1000"))
	}
}
