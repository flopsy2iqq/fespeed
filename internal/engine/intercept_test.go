package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/config"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/setuplock"
	"github.com/flopsy2iqq/fespeed/internal/sysconf"
	"github.com/flopsy2iqq/fespeed/internal/tun"
)

// interceptCalls keeps the calls of the start and stop sequences, in order.
func interceptCalls(calls []string) []string {
	var out []string
	for _, c := range calls {
		switch {
		case c == "listLinks", c == "watchLinks", c == "stackRun":
			continue
		}
		out = append(out, c)
	}
	return out
}

func twoSources(t *testing.T, persist bool) (*fakeOS, *testEngine) {
	f := newFakeOS(ethInfo(), phoneInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false)), Persist: persist})
	return f, te
}

func TestStartInterceptionSequence(t *testing.T) {
	f, te := twoSources(t, true)
	te.start(t)
	if te.ic == nil {
		t.Fatal("interception not active with two Up sources")
	}
	want := []string{
		"tunCleanup", "chooseSubnet", "openTun", "newRelay", "newICMP", "newStack",
		"openFirewall", "setIPv6Block", "addCaptureRoutes", "setMulticast:0x1000", "flushDNS",
	}
	if got := interceptCalls(f.callList()); !slices.Equal(got, want) {
		t.Fatalf("start sequence\n got %v\nwant %v", got, want)
	}
	if got := f.fws[0].lastV6(); !slices.Equal(got, []uint64{0x1000, 0x2000}) {
		t.Fatalf("IPv6 block on %#x", got)
	}
	st := te.ic.stack.(*fakeStack)
	addrs := st.o.LinkAddrs()
	if !slices.Contains(addrs, ethInfo().IPv4) || !slices.Contains(addrs, phoneInfo().IPv4) {
		t.Fatalf("loop addresses %v", addrs)
	}
	if st.o.TunAddr != netip.MustParseAddr("172.19.0.1") || st.h.TCP == nil || st.h.UDP == nil || st.h.ICMPEcho == nil || st.h.Loop == nil {
		t.Fatalf("stack options %+v handlers %+v", st.o, st.h)
	}
	if p := te.Snapshot().Power; !p.Wanted || !p.Active || p.Reason != model.PauseNone {
		t.Fatalf("power %+v", p)
	}
}

func TestStopSequenceCallsEveryStopOnce(t *testing.T) {
	f, te := twoSources(t, true)
	te.start(t)
	f.resetCalls()
	te.stopInterception()
	want := []string{
		"removeCaptureRoutes", "fwClose", "clearMulticast", "relayClose", "icmpClose", "stackClose", "devClose", "flushDNS",
	}
	if got := interceptCalls(f.callList()); !slices.Equal(got, want) {
		t.Fatalf("stop sequence\n got %v\nwant %v", got, want)
	}
	if te.ic != nil {
		t.Fatal("interception still recorded")
	}
	te.stopInterception()
	if got := interceptCalls(f.callList()); len(got) != len(want) {
		t.Fatalf("second stop called %v", got[len(want):])
	}
}

func TestRunTeardownStopsEverything(t *testing.T) {
	f, te := twoSources(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- te.Run(ctx) }()
	waitFor(t, func() bool { return te.Snapshot().Power.Active }, "interception active")
	if got := interceptCalls(f.callList())[0]; got != "tunCleanup" {
		t.Fatalf("first call %q, want the startup cleanup", got)
	}

	f.resetCalls()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	for _, name := range []string{"removeCaptureRoutes", "fwClose", "clearMulticast", "relayClose", "icmpClose", "stackClose", "devClose", "flushDNS"} {
		if n := f.count(name); n != 1 {
			t.Errorf("%s called %d times, want 1", name, n)
		}
	}
	if f.watcher.closed != 1 {
		t.Errorf("watcher closed %d times", f.watcher.closed)
	}
	for _, p := range f.probers {
		if !p.isStopped() {
			t.Errorf("prober of %s still running", p.link.ID)
		}
	}
	if p := te.Snapshot().Power; p.Active {
		t.Errorf("snapshot after Run: %+v", p)
	}
	if err := te.Run(context.Background()); err == nil {
		t.Error("second Run succeeded")
	}
}

func TestRunCleansLeftoversWhenPowerOff(t *testing.T) {
	f := newFakeOS(ethInfo())
	path := writeConfig(t, src(guidEth, true))
	st := config.NewStore(path)
	if _, err := st.Update(func(c *config.Config) error { c.Power = false; return nil }); err != nil {
		t.Fatal(err)
	}
	te := newTest(t, f, Options{ConfigPath: path, Persist: true})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- te.Run(ctx) }()
	waitFor(t, func() bool { return f.count("listLinks") > 0 }, "first adapter listing")
	cancel()
	<-done
	calls := f.callList()
	if len(calls) == 0 || calls[0] != "tunCleanup" {
		t.Fatalf("calls %v, want the leftover cleanup first", calls)
	}
	if f.count("openTun") != 0 {
		t.Fatal("interception started while power is off")
	}
	if r := te.Snapshot().Power.Reason; r != model.PauseOff {
		t.Fatalf("reason %q", r)
	}
}

func TestStartFailureRollsBackAndRetries(t *testing.T) {
	f, te := twoSources(t, true)
	f.setFail("addCaptureRoutes", errors.New("access denied"))
	te.start(t)
	if te.ic != nil {
		t.Fatal("interception active after a failed step")
	}
	p := te.Snapshot().Power
	if p.Reason != model.PauseError || !strings.Contains(p.Detail, "access denied") {
		t.Fatalf("power %+v", p)
	}
	for _, name := range []string{"fwClose", "relayClose", "stackClose", "devClose"} {
		if n := f.count(name); n != 1 {
			t.Errorf("rollback: %s called %d times", name, n)
		}
	}
	if f.count("removeCaptureRoutes") != 0 {
		t.Error("removed routes that were never added")
	}

	f.setFail("addCaptureRoutes", nil)
	te.clk.Add(59 * time.Second)
	te.tick()
	if te.ic != nil {
		t.Fatal("retried before the backoff")
	}
	te.clk.Add(time.Second)
	te.tick()
	if te.ic == nil {
		t.Fatalf("not retried after a minute: %+v", te.Snapshot().Power)
	}
}

// TestStartFailureBeforeTheAdapterRetriesSoon: a start that ended before the
// adapter was touched costs nothing and is retried after 5 s.
func TestStartFailureBeforeTheAdapterRetriesSoon(t *testing.T) {
	for _, c := range []struct {
		call string
		err  error
	}{
		{"chooseSubnet", errors.New("no free subnet")},
		{"openTun", tun.ErrOtherInstance},
		{"openTun", setuplock.ErrBusy},
	} {
		t.Run(c.call, func(t *testing.T) {
			f, te := twoSources(t, true)
			f.setFail(c.call, c.err)
			te.start(t)
			f.setFail(c.call, nil)
			te.clk.Add(5 * time.Second)
			te.tick()
			if te.ic == nil {
				t.Fatalf("not retried after 5 s: %+v", te.Snapshot().Power)
			}
		})
	}
}

// TestBrokenDriverStopsTheRetries reproduces the report of December 2026: the
// Wintun driver package was broken and the service asked Plug and Play for
// the adapter once a minute for weeks.
func TestBrokenDriverStopsTheRetries(t *testing.T) {
	f, te := twoSources(t, true)
	f.setFail("openTun", fmt.Errorf("tun: create adapter: %w", tun.ErrDriverBroken))
	te.start(t)
	for range 24 * 60 { // a day, looked at every minute
		te.clk.Add(time.Minute)
		te.tick()
	}
	if n := f.count("openTun"); n != driverAttempts {
		t.Fatalf("the adapter was asked for %d times in a day, want %d", n, driverAttempts)
	}
	s := te.Snapshot()
	if s.Power.Active || !s.Power.Wanted || s.Power.Reason != model.PauseDriver {
		t.Fatalf("power %+v", s.Power)
	}
	if !hasWarning(s, model.WarnDriver) {
		t.Fatalf("no %q warning: %+v", model.WarnDriver, s.Warnings)
	}

	// "Повторить" in the window sends power.set on while power is on.
	f.setFail("openTun", nil)
	if _, err := te.Handle(context.Background(), model.CmdPowerSet, raw(t, model.PowerArgs{On: true})); err != nil {
		t.Fatal(err)
	}
	te.applyConfig()
	te.settle()
	s = te.Snapshot()
	if te.ic == nil || !s.Power.Active || hasWarning(s, model.WarnDriver) {
		t.Fatalf("after the retry: power %+v, warnings %+v", s.Power, s.Warnings)
	}
}

// TestOtherSettingsDoNotRetry: only power.set asks for a new attempt; a mode
// change leaves the wait alone.
func TestOtherSettingsDoNotRetry(t *testing.T) {
	f, te := twoSources(t, true)
	f.setFail("openTun", errors.New("no adapter"))
	te.start(t)
	if _, err := te.Handle(context.Background(), model.CmdModeSet, raw(t, model.ModeArgs{Mode: model.ModeMax})); err != nil {
		t.Fatal(err)
	}
	te.applyConfig()
	te.settle()
	if n := f.count("openTun"); n != 1 {
		t.Fatalf("the adapter was asked for %d times, want 1", n)
	}
}

func TestFirewallFailureWarnsAndRetries(t *testing.T) {
	f, te := twoSources(t, true)
	f.setFail("openFirewall", errors.New("BFE is not running"))
	te.start(t)
	if te.ic == nil {
		t.Fatal("a WFP failure must not stop interception")
	}
	if !hasWarning(te.Snapshot(), model.WarnDNSUnprotected) {
		t.Fatalf("warnings %+v", te.Snapshot().Warnings)
	}
	f.setFail("openFirewall", nil)
	te.clk.Add(5 * time.Second)
	te.tick()
	if te.ic.fw == nil {
		t.Fatal("WFP not retried")
	}
	if hasWarning(te.Snapshot(), model.WarnDNSUnprotected) {
		t.Fatal("warning kept after the retry succeeded")
	}
}

func TestLoopPausesInterception(t *testing.T) {
	_, te := twoSources(t, true)
	te.start(t)
	te.ic.stack.(*fakeStack).h.Loop(ethInfo().IPv4)
	select {
	case <-te.kick:
	default:
		t.Fatal("a loop packet did not wake the loop")
	}
	te.tick()
	if te.ic != nil || te.Snapshot().Power.Reason != model.PauseLoop {
		t.Fatalf("power %+v", te.Snapshot().Power)
	}
	if !hasWarning(te.Snapshot(), model.WarnLoop) {
		t.Fatal("no loop warning")
	}
	te.clk.Add(34 * time.Second)
	te.tick()
	if te.ic != nil {
		t.Fatal("resumed before 30 s + 5 s")
	}
	te.clk.Add(time.Second)
	te.tick()
	if te.ic == nil {
		t.Fatalf("not resumed: %+v", te.Snapshot().Power)
	}
}

func TestAllDownPausesAfterTenSeconds(t *testing.T) {
	f := newFakeOS(ethInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	for range 3 {
		te.clk.Add(time.Second)
		te.round(t, guidEth, model.RoundNone)
	}
	if te.ic == nil {
		t.Fatal("paused at once")
	}
	te.clk.Add(9 * time.Second)
	te.tick()
	if te.ic == nil {
		t.Fatal("paused before 10 s")
	}
	te.clk.Add(time.Second)
	te.tick()
	if te.ic != nil || te.Snapshot().Power.Reason != model.PauseAllDown {
		t.Fatalf("power %+v", te.Snapshot().Power)
	}
}

func TestForwardingPausesInterception(t *testing.T) {
	f, te := twoSources(t, true)
	te.start(t)
	f.mu.Lock()
	f.flags[phoneInfo().LUID] = sysconf.IfFlags{WeakHostSend: true}
	f.mu.Unlock()
	te.tick()
	p := te.Snapshot().Power
	if te.ic != nil || p.Reason != model.PauseForwarding || p.Detail != "Ethernet 5" {
		t.Fatalf("power %+v", p)
	}
	if !hasWarning(te.Snapshot(), model.WarnHotspot) {
		t.Fatal("no hotspot warning")
	}
}

func TestForwardingPausesEvenWithoutAlias(t *testing.T) {
	phone := phoneInfo()
	phone.Alias = ""
	f := newFakeOS(ethInfo(), phone)
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false))})
	te.start(t)
	f.mu.Lock()
	f.flags[phone.LUID] = sysconf.IfFlags{Forwarding: true}
	f.mu.Unlock()
	te.tick()
	if p := te.Snapshot().Power; te.ic != nil || p.Reason != model.PauseForwarding || p.Detail == "" {
		t.Fatalf("power %+v", p)
	}
	if w := findWarning(te.Snapshot(), model.WarnHotspot); w == nil || w.Link != guidPhone {
		t.Fatalf("hotspot warning %+v", w)
	}
}

func TestOtherVPNPausesInterception(t *testing.T) {
	f, te := twoSources(t, true)
	te.start(t)
	f.mu.Lock()
	f.vpnAlias = "WireGuard"
	f.mu.Unlock()
	te.clk.Add(2 * time.Second)
	te.tick()
	p := te.Snapshot().Power
	if te.ic != nil || p.Reason != model.PauseOtherVPN || p.Detail != "WireGuard" {
		t.Fatalf("power %+v", p)
	}
	w := findWarning(te.Snapshot(), model.WarnOtherVPN)
	if w == nil || w.Text != "Работает другой VPN (WireGuard). fespeed приостановлен, пока он активен." {
		t.Fatalf("warning %+v", w)
	}
}

func TestCrashLoopNeverStarts(t *testing.T) {
	f := newFakeOS(ethInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true)), ForcePause: model.PauseCrashLoop})
	te.start(t)
	if te.ic != nil || f.count("openTun") != 0 {
		t.Fatal("interception started in crash-loop")
	}
	if te.Snapshot().Power.Reason != model.PauseCrashLoop || !hasWarning(te.Snapshot(), model.WarnCrashLoop) {
		t.Fatalf("snapshot %+v", te.Snapshot())
	}
}

func TestPrimaryChangeMovesMulticastRoutes(t *testing.T) {
	f, te := twoSources(t, true)
	te.start(t)
	f.resetCalls()
	if _, err := te.Handle(context.Background(), model.CmdSourcesSet, raw(t, model.SourcesSetArgs{Sources: []model.SourceSelection{
		{GUID: guidEth, Enabled: true}, {GUID: guidPhone, Enabled: true, Primary: true},
	}})); err != nil {
		t.Fatal(err)
	}
	te.applyConfig()
	te.refreshLinks()
	te.settle()
	if f.count("setMulticast:0x2000") != 1 {
		t.Fatalf("calls %v", f.callList())
	}
}

func TestWatchdogStallExits(t *testing.T) {
	f, te := twoSources(t, true)
	te.tune.stall = 300 * time.Millisecond
	te.tune.watchdogEvery = 50 * time.Millisecond
	f.mu.Lock()
	f.wdQuery = func(context.Context, netip.AddrPort) error { return errors.New("no answer") }
	f.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- te.Run(ctx) }()
	waitFor(t, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return slices.Contains(f.exits, 2)
	}, "exit code 2 after a failed synthetic probe")
	cancel()
	<-done
}

// TestSlowTeardownDoesNotTripWatchdog: once teardown starts the TUN loops
// stop beating by design. A slow stop (bounded waits for the relay and the
// stack) must not look like a hang: an exit with code 2 during a requested
// service stop would make SCM restart the service.
func TestSlowTeardownDoesNotTripWatchdog(t *testing.T) {
	f, te := twoSources(t, true)
	te.tune.stall = 400 * time.Millisecond
	te.tune.watchdogEvery = 50 * time.Millisecond
	te.tune.tick = 20 * time.Millisecond
	te.tune.stopWait = 3 * time.Second
	f.mu.Lock()
	f.stackLinger = time.Second // well over the stall
	f.mu.Unlock()
	exits := func() []int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return slices.Clone(f.exits)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- te.Run(ctx) }()
	waitFor(t, func() bool { return te.Snapshot().Power.Active }, "interception active")
	time.Sleep(600 * time.Millisecond) // longer than the stall: the TUN loops beat
	if got := exits(); len(got) != 0 {
		t.Fatalf("watchdog fired while running: %v", got)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	if got := exits(); len(got) != 0 {
		t.Fatalf("watchdog fired during the stop: %v", got)
	}
}

// TestCrashLoopRunLeavesTunAlone: in crash-loop the service runs "without
// TUN and routes" (spec 11), so it does not even clean leftovers: the step
// that keeps crashing may be that one.
func TestCrashLoopRunLeavesTunAlone(t *testing.T) {
	f := newFakeOS(ethInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true)), Persist: true, ForcePause: model.PauseCrashLoop})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- te.Run(ctx) }()
	waitFor(t, func() bool { return f.count("listLinks") > 0 }, "first adapter listing")
	cancel()
	<-done
	for _, name := range []string{"tunCleanup", "openTun", "clearMulticast"} {
		if n := f.count(name); n != 0 {
			t.Errorf("%s called %d times in crash-loop", name, n)
		}
	}
}

func TestMulticastRoutesRetriedAfterFailure(t *testing.T) {
	f, te := twoSources(t, true)
	f.setFail("setMulticast:0x1000", errors.New("element not found"))
	te.start(t)
	if te.ic == nil {
		t.Fatal("a multicast failure must not stop interception")
	}
	if n := f.count("setMulticast:0x1000"); n != 1 {
		t.Fatalf("%d attempts", n)
	}
	f.setFail("setMulticast:0x1000", nil)
	te.tick()
	if n := f.count("setMulticast:0x1000"); n != 1 {
		t.Fatalf("retried at once (%d attempts)", n)
	}
	te.clk.Add(5 * time.Second)
	te.tick()
	if n := f.count("setMulticast:0x1000"); n != 2 {
		t.Fatalf("not retried after 5 s (%d attempts)", n)
	}
	te.clk.Add(10 * time.Second)
	te.tick()
	if n := f.count("setMulticast:0x1000"); n != 2 {
		t.Fatalf("set again after success (%d attempts)", n)
	}
}

func TestStackFailureStopsAndRetries(t *testing.T) {
	f, te := twoSources(t, true)
	te.start(t)
	te.ic.stack.(*fakeStack).fail <- errors.New("wintun: read failed")
	select {
	case err := <-te.stackDone():
		te.stackFailed(err)
		te.settle()
	case <-time.After(2 * time.Second):
		t.Fatal("stack exit not delivered")
	}
	p := te.Snapshot().Power
	if te.ic != nil || p.Reason != model.PauseError || !strings.Contains(p.Detail, "адаптер fespeed перестал работать") || !strings.Contains(p.Detail, "wintun: read failed") {
		t.Fatalf("power %+v", p)
	}
	for _, name := range []string{"removeCaptureRoutes", "fwClose", "clearMulticast", "relayClose", "icmpClose", "stackClose", "devClose"} {
		if n := f.count(name); n != 1 {
			t.Errorf("%s called %d times", name, n)
		}
	}
	te.clk.Add(4 * time.Second)
	te.tick()
	if te.ic != nil {
		t.Fatal("restarted before the backoff")
	}
	te.clk.Add(time.Second)
	te.tick()
	if te.ic == nil {
		t.Fatalf("not restarted after 5 s: %+v", te.Snapshot().Power)
	}
}

func hasWarning(s model.Snapshot, code string) bool { return findWarning(s, code) != nil }

func findWarning(s model.Snapshot, code string) *model.Warning {
	for i := range s.Warnings {
		if s.Warnings[i].Code == code {
			return &s.Warnings[i]
		}
	}
	return nil
}

// TestIPv6BlockKeepsSourcesWithoutIPv4: spec 6.10 blocks IPv6 through every
// assigned source while interception runs. A source whose DHCPv4 lease
// lapsed (APIPA, no IPv4 default route) keeps its IPv6 from RA, so its rules
// must stay, also while it is unplugged; they go when it is removed.
func TestIPv6BlockKeepsSourcesWithoutIPv4(t *testing.T) {
	f, te := twoSources(t, true)
	te.start(t)
	fw := f.fws[0]

	apipa := phoneInfo()
	apipa.IPv4 = netip.MustParseAddr("169.254.10.20")
	apipa.Gateway = netip.Addr{}
	apipa.HasDefaultRoute = false
	f.setInfos(ethInfo(), apipa)
	te.refreshLinks()
	te.settle()
	if te.ic == nil || te.rts[guidPhone].usable {
		t.Fatalf("interception %v, phone usable %v", te.ic != nil, te.rts[guidPhone].usable)
	}
	if got := fw.lastV6(); !slices.Contains(got, phoneInfo().LUID) {
		t.Fatalf("IPv6 block on %#x, want the phone kept", got)
	}
	if phone := te.Snapshot().Links[1]; phone.ID != guidPhone || !phone.IPv6Blocked {
		t.Fatalf("phone %+v, want IPv6 shown as blocked", phone)
	}

	f.setInfos(ethInfo())
	te.refreshLinks()
	te.settle()
	if got := fw.lastV6(); !slices.Contains(got, phoneInfo().LUID) {
		t.Fatalf("IPv6 block on %#x after unplugging, want the enabled phone kept", got)
	}
	if phone := te.Snapshot().Links[1]; phone.IPv6Blocked {
		t.Fatalf("absent phone shown as blocked: %+v", phone)
	}

	if _, err := setSources(t, te, sel(guidEth, true, true)); err != nil {
		t.Fatal(err)
	}
	te.applyConfig()
	te.refreshLinks()
	te.settle()
	if got := fw.lastV6(); !slices.Equal(got, []uint64{ethInfo().LUID}) {
		t.Fatalf("IPv6 block on %#x after removing the phone", got)
	}
}

// TestIPv6BlockCoversSourcesNotYetUsable: a source present but not usable
// when interception starts is blocked from the first rule set on.
func TestIPv6BlockCoversSourcesNotYetUsable(t *testing.T) {
	noRoute := phoneInfo()
	noRoute.HasDefaultRoute = false
	f := newFakeOS(ethInfo(), noRoute)
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false))})
	te.start(t)
	if te.ic == nil {
		t.Fatal("interception not active")
	}
	f.fws[0].mu.Lock()
	first := slices.Clone(f.fws[0].v6[0])
	f.fws[0].mu.Unlock()
	if !slices.Equal(first, []uint64{ethInfo().LUID, phoneInfo().LUID}) {
		t.Fatalf("first IPv6 block on %#x", first)
	}
}
