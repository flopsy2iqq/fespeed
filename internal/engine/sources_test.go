package engine

import (
	"errors"
	"math"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/balancer"
	"github.com/flopsy2iqq/fespeed/internal/config"
	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/links"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/stats"
	"github.com/flopsy2iqq/fespeed/internal/sysconf"
)

func src(id model.LinkID, primary bool) model.SourceConfig {
	return model.SourceConfig{GUID: id, Enabled: true, Primary: primary}
}

func TestSourceStartsProbingThenUpAfterBurst(t *testing.T) {
	f := newFakeOS(ethInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.applyConfig()
	te.refreshLinks()
	te.settle()

	rt := te.rts[guidEth]
	if rt == nil || rt.sess == nil {
		t.Fatal("no probing runtime for the configured source")
	}
	if got := rt.m.State(); got != model.StateProbing {
		t.Fatalf("state %v, want probing", got)
	}
	ps := f.probersFor(guidEth)
	if len(ps) != 1 || ps[0].link.IPv4 != ethInfo().IPv4 || ps[0].link.IfIndex != ethInfo().IfIndex {
		t.Fatalf("probers %+v", ps)
	}
	te.pumpBursts(t)
	if got := rt.m.State(); got != model.StateUp {
		t.Fatalf("after burst: %v, want up", got)
	}
	if l, ok := te.sourceLink(guidEth); !ok || l.IPv4 != ethInfo().IPv4 {
		t.Fatalf("relay source link %+v %v", l, ok)
	}
}

func TestSourceLimitedAfterRUOnlyBurst(t *testing.T) {
	f := newFakeOS(ethInfo())
	f.burst[guidEth] = []model.RoundOutcome{model.RoundRUOnly, model.RoundNone, model.RoundRUOnly}
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	if got := te.rts[guidEth].m.State(); got != model.StateLimited {
		t.Fatalf("state %v, want limited", got)
	}
}

func TestAbsentSourceIsDownWithoutProber(t *testing.T) {
	f := newFakeOS(ethInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false))})
	te.start(t)
	rt := te.rts[guidPhone]
	if rt == nil {
		t.Fatal("no runtime for an enabled absent source")
	}
	if rt.sess != nil || len(f.probersFor(guidPhone)) != 0 {
		t.Fatal("an absent source must not be probed")
	}
	if got := rt.m.State(); got != model.StateDown {
		t.Fatalf("state %v, want down", got)
	}
	if _, ok := te.sourceLink(guidPhone); ok {
		t.Fatal("absent source resolvable for the relay")
	}
}

func TestSourceDisappearsAndReturns(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false))})
	te.start(t)
	if te.ic == nil {
		t.Fatal("interception not active")
	}
	rel := f.lastRelay()
	old := f.probersFor(guidPhone)[0]

	f.setInfos(ethInfo()) // phone unplugged
	te.refreshLinks()
	te.settle()

	rt := te.rts[guidPhone]
	if got := rt.m.State(); got != model.StateDown {
		t.Fatalf("state %v, want down", got)
	}
	if !slices.Contains(rel.linkDowns(), linkDownCall{guidPhone, true}) {
		t.Fatalf("relay LinkDown calls %v, want phone with osEvent", rel.linkDowns())
	}
	if _, ok := te.sourceLink(guidPhone); ok {
		t.Fatal("vanished source still resolvable")
	}
	waitFor(t, old.isStopped, "old prober stopped")

	f.setInfos(ethInfo(), phoneInfo())
	te.refreshLinks()
	te.settle()
	if got := rt.m.State(); got != model.StateProbing {
		t.Fatalf("reappeared: %v, want probing", got)
	}
	if n := len(f.probersFor(guidPhone)); n != 2 {
		t.Fatalf("%d probers, want a new one", n)
	}
	te.pumpBursts(t)
	if got := rt.m.State(); got != model.StateUp {
		t.Fatalf("after burst: %v", got)
	}
}

func TestSourceAddressChangeResetsFlowsAndRebinds(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false))})
	te.start(t)
	rel := f.lastRelay()

	moved := phoneInfo()
	moved.IPv4 = netip.MustParseAddr("192.168.42.101")
	moved.IfIndex = 13
	f.setInfos(ethInfo(), moved)
	te.refreshLinks()
	te.settle()

	if !slices.Contains(rel.linkDowns(), linkDownCall{guidPhone, true}) {
		t.Fatalf("relay LinkDown calls %v", rel.linkDowns())
	}
	rt := te.rts[guidPhone]
	if got := rt.m.State(); got != model.StateProbing {
		t.Fatalf("state %v, want probing", got)
	}
	l, ok := te.sourceLink(guidPhone)
	if !ok || l.IPv4 != moved.IPv4 || l.IfIndex != 13 {
		t.Fatalf("relay link %+v, want the new address and index", l)
	}
	ps := f.probersFor(guidPhone)
	if len(ps) != 2 || ps[1].link.IPv4 != moved.IPv4 {
		t.Fatalf("probers %+v", ps)
	}
	waitFor(t, ps[0].isStopped, "old prober stopped")
}

// TestRelayLinkDownSeesTheNewView checks review focus 1: when the relay
// resets the flows of a link, the apps reconnect at once, so by then the
// relay's source lookup and the balancer must already show the change: no
// dial through the old address or interface index, no new flow on a link
// that just went Down.
func TestRelayLinkDownSeesTheNewView(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false))})
	te.start(t)
	rel := f.lastRelay()
	type view struct {
		link   dialer.Link
		ok     bool
		chosen []model.LinkID
	}
	var seen []view
	rel.onDown = func(id model.LinkID, _ bool) {
		l, ok := te.sourceLink(id)
		d := te.bal.Choose(balancer.Request{
			Proto: model.ProtoTCP,
			Src:   netip.MustParseAddrPort("172.19.0.1:50000"),
			Dst:   netip.MustParseAddrPort("93.184.215.14:443"),
			Class: model.ClassBulk,
			Key:   "example.com",
		})
		seen = append(seen, view{l, ok, append([]model.LinkID{d.Link}, d.Fallbacks...)})
	}

	// Address and interface index change.
	moved := phoneInfo()
	moved.IPv4 = netip.MustParseAddr("192.168.42.101")
	moved.IfIndex = 13
	f.setInfos(ethInfo(), moved)
	te.refreshLinks()
	te.settle()
	if len(seen) != 1 {
		t.Fatalf("%d LinkDown calls, want 1", len(seen))
	}
	if v := seen[0]; v.ok && (v.link.IPv4 != moved.IPv4 || v.link.IfIndex != moved.IfIndex) {
		t.Fatalf("relay saw the stale link %+v during LinkDown", v.link)
	}
	if slices.Contains(seen[0].chosen, guidPhone) {
		t.Fatalf("balancer offered the re-probing phone %v during LinkDown", seen[0].chosen)
	}

	// Unplugged.
	seen = nil
	f.setInfos(ethInfo())
	te.refreshLinks()
	te.settle()
	if len(seen) != 1 || seen[0].ok {
		t.Fatalf("relay could still resolve the unplugged phone during LinkDown: %+v", seen)
	}

	// Down by probes.
	f.setInfos(ethInfo(), moved)
	te.refreshLinks()
	te.settle()
	te.pumpBursts(t)
	if got := te.rts[guidPhone].m.State(); got != model.StateUp {
		t.Fatalf("phone %v, want up", got)
	}
	seen = nil
	for range 3 {
		te.clk.Add(time.Second)
		te.round(t, guidPhone, model.RoundNone)
	}
	if len(seen) != 1 {
		t.Fatalf("%d LinkDown calls, want 1", len(seen))
	}
	if slices.Contains(seen[0].chosen, guidPhone) {
		t.Fatalf("balancer still offered the Down phone %v during LinkDown", seen[0].chosen)
	}
}

func TestUnchangedRefreshKeepsProber(t *testing.T) {
	f := newFakeOS(ethInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	te.refreshLinks()
	te.settle()
	if n := len(f.probersFor(guidEth)); n != 1 {
		t.Fatalf("%d probers after an unrelated change", n)
	}
	if got := te.rts[guidEth].m.State(); got != model.StateUp {
		t.Fatalf("state %v", got)
	}
}

func TestProbeDownResetsOnlyQuietFlows(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false))})
	te.start(t)
	rel := f.lastRelay()
	for range 3 {
		te.clk.Add(time.Second)
		te.round(t, guidPhone, model.RoundNone)
	}
	if got := te.rts[guidPhone].m.State(); got != model.StateDown {
		t.Fatalf("state %v, want down", got)
	}
	downs := rel.linkDowns()
	if !slices.Contains(downs, linkDownCall{guidPhone, false}) || slices.Contains(downs, linkDownCall{guidPhone, true}) {
		t.Fatalf("relay LinkDown calls %v, want only the probe variant", downs)
	}
}

func TestPassiveRxKeepsLinkUp(t *testing.T) {
	f := newFakeOS(ethInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	fl := te.stats.StartFlow(flowMeta(guidEth, model.ClassBulk))
	defer fl.End()
	for range 4 {
		te.clk.Add(time.Second)
		fl.AddRx(1500)
		te.tick()
		te.round(t, guidEth, model.RoundNone)
	}
	if got := te.rts[guidEth].m.State(); got != model.StateUp {
		t.Fatalf("state %v: received bytes must keep the link up", got)
	}
}

func TestAdoptedGUIDIsRewrittenInConfig(t *testing.T) {
	phone := phoneInfo()
	f := newFakeOS(ethInfo())
	path := writeConfig(t, src(guidEth, true), model.SourceConfig{GUID: guidPhone, Enabled: true, Fingerprint: phone.Fingerprint})
	te := newTest(t, f, Options{ConfigPath: path, Persist: true})
	te.start(t)

	// Only adapters that appear after the start window are adopted.
	te.clk.Add(links.StartWindow + time.Second)
	phone.ID = guidNew // replugged: Windows gave the RNDIS adapter a new GUID
	f.setInfos(ethInfo(), phone)
	te.refreshLinks()
	te.settle()

	cfg, err := config.NewStore(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Sources) != 2 || cfg.Sources[1].GUID != guidNew {
		t.Fatalf("stored sources %+v, want the adopted GUID", cfg.Sources)
	}
	if te.rts[guidPhone] != nil || te.rts[guidNew] == nil {
		t.Fatalf("runtimes not re-keyed: %v", keys(te.rts))
	}
	if got := te.rts[guidNew].m.State(); got != model.StateProbing {
		t.Fatalf("adopted source %v, want probing", got)
	}
}

func TestRunModeDoesNotPersistAdoption(t *testing.T) {
	phone := phoneInfo()
	path := writeConfig(t, model.SourceConfig{GUID: guidPhone, Enabled: true, Primary: true, Fingerprint: phone.Fingerprint})
	f := newFakeOS()
	te := newTest(t, f, Options{ConfigPath: path, Persist: false})
	te.start(t)
	// The phone comes back with a new GUID after the start window.
	te.clk.Add(links.StartWindow + time.Second)
	phone.ID = guidNew
	f.setInfos(phone)
	te.refreshLinks()
	te.settle()
	if te.rts[guidNew] == nil {
		t.Fatal("adoption not applied in memory")
	}
	cfg, err := config.NewStore(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Sources[0].GUID != guidPhone {
		t.Fatalf("run mode wrote the config: %+v", cfg.Sources)
	}
}

func TestConnectTimeoutsTriggerSuspicionBurst(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false))})
	te.start(t)
	te.clk.Add(2 * time.Second)
	f.burst[guidPhone] = []model.RoundOutcome{model.RoundNone, model.RoundNone, model.RoundNone}
	h := healthView{te.Engine}
	for range 3 {
		h.ConnectTimeout(guidPhone)
	}
	select {
	case <-te.kick:
	default:
		t.Fatal("suspicion did not wake the loop")
	}
	te.checkBursts()
	te.pumpBursts(t)
	if got := te.rts[guidPhone].m.State(); got != model.StateDown {
		t.Fatalf("state %v, want down after a failed suspicion burst", got)
	}
}

// TestRxBetweenTicksVetoesSuspicion: a busy link whose SYNs queue behind a
// download loses hedges and so counts connect timeouts, while it keeps
// receiving. The health machine learns rx only once per tick, so the
// connect accounting must hand it the newest receive time first, or the
// "nothing received for 1 s" check of the suspicion passes.
func TestRxBetweenTicksVetoesSuspicion(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false))})
	te.start(t)
	fl := te.stats.StartFlow(flowMeta(guidPhone, model.ClassBulk))
	defer fl.End()
	h := healthView{te.Engine}
	te.clk.Add(2 * time.Second) // well past the last tick
	for range 3 {
		te.clk.Add(300 * time.Millisecond)
		fl.AddRx(64 << 10)
		h.ConnectTimeout(guidPhone)
	}
	if te.rts[guidPhone].m.Suspect() {
		t.Fatal("suspicion raised on a link that keeps receiving")
	}
	select {
	case <-te.kick:
		t.Fatal("the loop was woken for a burst")
	default:
	}
}

// TestConnectSuccessFeedsNewestRx: a connect success hands the machine the
// newest receive time as well.
func TestConnectSuccessFeedsNewestRx(t *testing.T) {
	f := newFakeOS(ethInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	fl := te.stats.StartFlow(flowMeta(guidEth, model.ClassBulk))
	defer fl.End()
	te.clk.Add(time.Second)
	fl.AddRx(1500)
	rx := te.stats.Link(guidEth).LastRx
	// The success is reported with a clock that lags the data path a bit.
	m := te.rts[guidEth].m
	te.clk.Add(-500 * time.Millisecond)
	healthView{te.Engine}.ConnectSuccess(guidEth)
	if got := m.LastRx(); !got.Equal(rx) {
		t.Fatalf("machine LastRx %v, want the newest stats rx %v", got, rx)
	}
}

// TestFlapsCountDownsInTheLastHour: the balancer and the GUI learn how often
// a source went Down within the last hour, whatever the cause.
func TestFlapsCountDownsInTheLastHour(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false))})
	te.start(t)
	flaps := func(id model.LinkID) (snap, view int) {
		t.Helper()
		te.publishSnapshot(te.clk.Now())
		for _, l := range te.Snapshot().Links {
			if l.ID == id {
				snap = l.Flaps1h
			}
		}
		for _, v := range te.linkViews() {
			if v.ID == id {
				view = v.Flaps1h
			}
		}
		return snap, view
	}
	want := func(id model.LinkID, n int) {
		t.Helper()
		if s, v := flaps(id); s != n || v != n {
			t.Fatalf("%s: flaps in the snapshot %d, in the balancer view %d, want %d", id, s, v, n)
		}
	}
	want(guidPhone, 0)

	// Down by probes.
	for range 3 {
		te.clk.Add(time.Second)
		te.round(t, guidPhone, model.RoundNone)
	}
	want(guidPhone, 1)
	// Up again: rounds do not count.
	for range 5 {
		te.clk.Add(time.Second)
		te.round(t, guidPhone, model.RoundBoth)
	}
	if got := te.rts[guidPhone].m.State(); got != model.StateUp {
		t.Fatalf("phone %v, want up", got)
	}
	want(guidPhone, 1)
	// Unplugged: Down reported by Windows.
	f.setInfos(ethInfo())
	te.refreshLinks()
	te.settle()
	want(guidPhone, 2)
	want(guidEth, 0)

	// The first Down leaves the hour, then the second.
	te.clk.Add(time.Hour - 4*time.Second)
	want(guidPhone, 1)
	te.clk.Add(10 * time.Second)
	want(guidPhone, 0)
}

// TestSaturationLowersCapacity: a source that proved 40 Mbit/s and now
// carries less while its probes queue (SRTT well above the minimum) is full:
// its capacity estimate follows the rate down at once instead of decaying
// 2 %/min, so the balancer stops treating it as having room.
func TestSaturationLowersCapacity(t *testing.T) {
	for name, c := range map[string]struct {
		tx      bool
		limited bool
		queued  time.Duration // probe RTT while the link carries the traffic
		rate    int           // bytes per second after the 40 Mbit/s phase
		want    float64       // capacity estimate at the end, bits/s
	}{
		"download queues":                 {queued: 200 * time.Millisecond, rate: 3125000, want: 25e6},
		"upload queues":                   {tx: true, queued: 200 * time.Millisecond, rate: 3125000, want: 25e6},
		"limited uses the Russian probes": {limited: true, queued: 200 * time.Millisecond, rate: 3125000, want: 25e6},
		"no queueing":                     {queued: 50 * time.Millisecond, rate: 3125000, want: 40e6},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeOS(ethInfo())
			outcome := model.RoundBoth
			if c.limited {
				outcome = model.RoundRUOnly
				f.burst[guidEth] = []model.RoundOutcome{model.RoundRUOnly, model.RoundRUOnly, model.RoundRUOnly}
			}
			// The measurement on Up fails at once: no saturation counts while
			// one runs, and the estimate stays at the floor.
			f.setMeasure(fixedSpeed(nil))
			te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
			te.start(t)
			te.pumpMeasured(t, guidEth)
			if st, want := te.rts[guidEth].m.State(), map[bool]model.LinkState{false: model.StateUp, true: model.StateLimited}[c.limited]; st != want {
				t.Fatalf("state %v, want %v", st, want)
			}
			fl := te.stats.StartFlow(flowMeta(guidEth, model.ClassBulk))
			defer fl.End()
			move := func(n int) {
				if c.tx {
					fl.AddTx(n)
				} else {
					fl.AddRx(n)
				}
			}
			capOf := func() float64 {
				if r := te.stats.Link(guidEth); c.tx {
					return r.CapTx
				} else {
					return r.CapRx
				}
			}
			for range 3 {
				te.clk.Add(time.Second)
				move(5e6)
				te.tick()
			}
			if got := capOf(); got != 40e6 {
				t.Fatalf("capacity %v after 40 Mbit/s", got)
			}
			te.roundRTT(t, guidEth, outcome, 40*time.Millisecond)
			for range 5 {
				te.roundRTT(t, guidEth, outcome, c.queued)
			}
			// A lasting queue at the lower rate: after saturationTicks the
			// estimate drops to the peak of the last 10 s, which after 12 s
			// is the new rate.
			for range 12 {
				te.clk.Add(time.Second)
				move(c.rate)
				te.tick()
			}
			if got := capOf(); math.Abs(got-c.want) > 0.01*c.want {
				t.Fatalf("capacity %.4g, want %.4g", got, c.want)
			}
		})
	}
}

// TestSaturationEndsWithTheQueue: when the downloads wind down the queue
// drains at once, but the smoothed SRTT stays high for several seconds. The
// falling rate of that tail is demand, not capacity: the estimate must not
// follow it down tick by tick (it would end at the 5 Mbit/s floor, level
// with a slow link, and the next download could go there).
func TestSaturationEndsWithTheQueue(t *testing.T) {
	f := newFakeOS(ethInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	fl := te.stats.StartFlow(flowMeta(guidEth, model.ClassBulk))
	defer fl.End()
	for range 3 {
		te.clk.Add(time.Second)
		fl.AddRx(5e6) // 40 Mbit/s
		te.tick()
	}
	te.roundRTT(t, guidEth, model.RoundBoth, 40*time.Millisecond)
	for range 5 {
		te.roundRTT(t, guidEth, model.RoundBoth, 200*time.Millisecond)
	}
	// The queue is gone: the newest probe is back at the minimum while the
	// SRTT is still more than 30 ms above it.
	te.roundRTT(t, guidEth, model.RoundBoth, 40*time.Millisecond)
	if rs := te.rts[guidEth].m.Foreign(); rs.SRTT()-rs.MinRTT() <= saturationDelay {
		t.Fatalf("SRTT %v, MinRTT %v: the test needs a lagging SRTT", rs.SRTT(), rs.MinRTT())
	}
	for _, n := range []int{3125000, 2e6, 1250000, 750000} { // 25, 16, 10, 6 Mbit/s
		te.clk.Add(time.Second)
		fl.AddRx(n)
		te.tick()
	}
	if got := te.stats.Link(guidEth).CapRx; got < 39e6 {
		t.Fatalf("capacity %.4g after the queue drained, want the 40 Mbit/s estimate kept", got)
	}
}

// TestSaturationNeedsLoad: queueing alone does not lower the estimate of a
// link that carries little of it (the queue may be elsewhere on the path).
func TestSaturationNeedsLoad(t *testing.T) {
	f := newFakeOS(ethInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	fl := te.stats.StartFlow(flowMeta(guidEth, model.ClassBulk))
	defer fl.End()
	for _, n := range []int{5e6, 5e6, 5e6, 125000, 125000, 125000} {
		te.clk.Add(time.Second)
		fl.AddRx(n)
		te.tick()
	}
	te.roundRTT(t, guidEth, model.RoundBoth, 40*time.Millisecond)
	for range 5 {
		te.roundRTT(t, guidEth, model.RoundBoth, 200*time.Millisecond)
	}
	te.clk.Add(time.Second)
	fl.AddRx(125000)
	te.tick()
	if got := te.stats.Link(guidEth).CapRx; got < 39e6 {
		t.Fatalf("capacity %.4g, want the 40 Mbit/s estimate kept", got)
	}
}

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func keys[V any](m map[model.LinkID]V) []model.LinkID {
	var out []model.LinkID
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// rasVPNInfo is a built-in Windows IKEv2/SSTP connection with "use default
// gateway on remote network": a PPP adapter (IfType 23) with 0.0.0.0/0.
func rasVPNInfo() model.LinkInfo {
	return model.LinkInfo{
		ID: "{66666666-6666-6666-6666-666666666666}", Alias: "Рабочий VPN", Description: "WAN Miniport (IKEv2)", LUID: 0x5000,
		IfIndex: 40, IfType: 23, Kind: model.KindOther, OperUp: true, IPv4: netip.MustParseAddr("10.8.0.5"), PrefixLen: 32,
		HasDefaultRoute: true, Metric: 1,
	}
}

// miniportVPNInfo is a commercial VPN client's virtual Ethernet miniport
// that is not on the overlay lists.
func miniportVPNInfo() model.LinkInfo {
	return model.LinkInfo{
		ID: "{77777777-7777-7777-7777-777777777777}", Alias: "Ethernet 3", Description: "Cisco AnyConnect Virtual Miniport Adapter for Windows x64",
		LUID: 0x6000, IfIndex: 41, IfType: 6, Kind: model.KindEthernet, OperUp: true, IPv4: netip.MustParseAddr("10.9.0.7"),
		PrefixLen: 24, HasDefaultRoute: true, Metric: 2,
	}
}

// builtinWifiInfo is a laptop's own Wi-Fi card the user did not select.
func builtinWifiInfo() model.LinkInfo {
	return model.LinkInfo{
		ID: "{88888888-8888-8888-8888-888888888888}", Alias: "Wi-Fi", Description: "Intel(R) Wi-Fi 6 AX201 160MHz", LUID: 0x7000,
		IfIndex: 9, IfType: 71, Kind: model.KindWiFi, OperUp: true, IPv4: netip.MustParseAddr("192.168.0.50"), PrefixLen: 24,
		Gateway: netip.MustParseAddr("192.168.0.1"), HasDefaultRoute: true, Metric: 10,
	}
}

func defaultRoute(luid uint64, metric uint32) sysconf.Route {
	return sysconf.Route{Dest: netip.MustParsePrefix("0.0.0.0/0"), LUID: luid, IfMetric: metric}
}

// TestOtherVPNOnAdaptersThatAreNotHardware: a full-tunnel VPN whose adapter
// passes links.Eligible (up, IPv4, a default route) must still pause
// fespeed (spec 7): only real hardware the user did not select counts as
// managed, and a RAS PPP connection never does.
func TestOtherVPNOnAdaptersThatAreNotHardware(t *testing.T) {
	for name, c := range map[string]struct {
		vpn      model.LinkInfo
		hardware bool
	}{
		// A PPP adapter is never physical, whatever the flag says.
		"ras ppp":          {rasVPNInfo(), true},
		"virtual miniport": {miniportVPNInfo(), false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeOS(ethInfo(), c.vpn)
			f.hardware[ethInfo().LUID] = true
			f.hardware[c.vpn.LUID] = c.hardware
			f.routes = []sysconf.Route{defaultRoute(ethInfo().LUID, 25), defaultRoute(c.vpn.LUID, 1)}
			te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
			te.start(t)
			if te.vpnWho != c.vpn.Alias {
				t.Fatalf("other VPN %q, want %q (managed %#x)", te.vpnWho, c.vpn.Alias, f.lastManaged())
			}
			if p := te.Snapshot().Power; p.Active || p.Reason != model.PauseOtherVPN {
				t.Fatalf("power %+v, want the other-vpn pause", p)
			}
		})
	}
}

// TestUnselectedHardwareAdapterIsNotAnotherVPN: the laptop's own Wi-Fi with a
// better metric than the selected Ethernet is not a VPN.
func TestUnselectedHardwareAdapterIsNotAnotherVPN(t *testing.T) {
	wifi := builtinWifiInfo()
	f := newFakeOS(ethInfo(), wifi)
	f.hardware[ethInfo().LUID] = true
	f.hardware[wifi.LUID] = true
	f.routes = []sysconf.Route{defaultRoute(ethInfo().LUID, 25), defaultRoute(wifi.LUID, 10)}
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	if te.vpnWho != "" || te.ic == nil {
		t.Fatalf("other VPN %q, interception %v", te.vpnWho, te.ic != nil)
	}
	if got := f.lastManaged(); !slices.Contains(got, wifi.LUID) {
		t.Fatalf("managed %#x, want the hardware Wi-Fi", got)
	}
}

// TestUnreadableHardwareFlagCountsOnlySources: without the flag the literal
// rule of spec 7 applies: only the configured sources are managed.
func TestUnreadableHardwareFlagCountsOnlySources(t *testing.T) {
	wifi := builtinWifiInfo()
	f := newFakeOS(ethInfo(), wifi)
	f.hwErr[wifi.LUID] = errors.New("GetIfEntry2: element not found")
	f.routes = []sysconf.Route{defaultRoute(ethInfo().LUID, 25), defaultRoute(wifi.LUID, 10)}
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	if got := f.lastManaged(); !slices.Equal(got, []uint64{ethInfo().LUID}) {
		t.Fatalf("managed %#x, want only the source", got)
	}
	if te.vpnWho != wifi.Alias {
		t.Fatalf("other VPN %q", te.vpnWho)
	}
}

// busyEth starts a test with one Up source measured at 40 Mbit/s that then
// carried a 25 Mbit/s download for 12 s without a queue: its estimate is
// still the measured 40 Mbit/s while every 3 s rate in the 10 s peak window
// is 25 Mbit/s, so a saturation shows as a drop to 25 Mbit/s.
func busyEth(t *testing.T) (*testEngine, *stats.Flow) {
	t.Helper()
	f := newFakeOS(ethInfo())
	f.setMeasure(fixedSpeed(map[model.LinkID]float64{guidEth: 40e6}))
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	te.pumpMeasured(t, guidEth)
	fl := te.stats.StartFlow(flowMeta(guidEth, model.ClassBulk))
	t.Cleanup(fl.End)
	for range 3 {
		te.roundRTT(t, guidEth, model.RoundBoth, 40*time.Millisecond)
	}
	for range 12 {
		te.clk.Add(time.Second)
		fl.AddRx(3125000) // 25 Mbit/s
		te.tick()
	}
	if got := te.stats.Link(guidEth).CapRx; got < 39e6 {
		t.Fatalf("setup: capacity %.4g, want the measured 40e6", got)
	}
	return te, fl
}

// queue makes the probes of both target sets of id show a lasting queue.
func (te *testEngine) queue(t *testing.T, id model.LinkID) {
	t.Helper()
	for range 5 {
		te.roundRTT(t, id, model.RoundBoth, 300*time.Millisecond)
	}
}

// capNear fails unless the receive estimate of id is within 1 % of want.
func (te *testEngine) capNear(t *testing.T, id model.LinkID, want float64, what string) {
	t.Helper()
	if got := te.stats.Link(id).CapRx; math.Abs(got-want) > 0.01*want {
		t.Fatalf("%s: capacity %.4g, want %.4g", what, got, want)
	}
}

// TestShortQueueKeepsCapacity: a queue that lasts fewer than saturationTicks
// ticks does not lower the estimate; the saturationTicks-th tick does.
func TestShortQueueKeepsCapacity(t *testing.T) {
	te, fl := busyEth(t)
	te.queue(t, guidEth)
	for range saturationTicks - 1 {
		te.clk.Add(time.Second)
		fl.AddRx(3125000)
		te.tick()
	}
	if got := te.stats.Link(guidEth).CapRx; got < 39e6 {
		t.Fatalf("capacity %.4g after a short queue, want 40e6 kept", got)
	}
	te.clk.Add(time.Second)
	fl.AddRx(3125000)
	te.tick()
	te.capNear(t, guidEth, 25e6, "after saturationTicks queued ticks")
}

// TestBurstyDownloadKeepsItsPeak: the user's field report. A download that
// dips between chunks under a lasting LTE queue (40 and 16 Mbit/s seconds in
// turn: 3 s rates of 32 and 24 Mbit/s) must keep the estimate at its peak;
// following the dips pushed a fast phone below a 5 Mbit/s cable.
func TestBurstyDownloadKeepsItsPeak(t *testing.T) {
	te, fl := busyEth(t)
	te.queue(t, guidEth)
	for i := range 30 {
		te.clk.Add(time.Second)
		if i%2 == 0 {
			fl.AddRx(5e6) // 40 Mbit/s
		} else {
			fl.AddRx(2e6) // 16 Mbit/s
		}
		te.tick()
	}
	if n := te.rts[guidEth].satRx; n < saturationTicks {
		t.Fatalf("setup: %d saturated ticks in a row, want the queue to count as saturation", n)
	}
	te.capNear(t, guidEth, 32e6, "after a bursty download")
}

// TestStateChangeRestartsSaturationCount: Up reads the foreign probes and
// Limited the Russian ones, so the saturated ticks in a row count again from
// zero when the state changes.
func TestStateChangeRestartsSaturationCount(t *testing.T) {
	te, fl := busyEth(t)
	te.queue(t, guidEth)
	for range saturationTicks - 1 {
		te.clk.Add(time.Second)
		fl.AddRx(3125000)
		te.tick()
	}
	// Up -> Limited: the foreign targets are lost while the HTTPS check
	// fails; the Russian probes keep showing the queue.
	rt := te.rts[guidEth]
	te.handleMsg(httpsMsg{id: guidEth, gen: rt.sess.gen})
	for range 3 {
		te.clk.Add(time.Second)
		fl.AddRx(3125000)
		te.roundRTT(t, guidEth, model.RoundRUOnly, 300*time.Millisecond)
	}
	if st := rt.m.State(); st != model.StateLimited {
		t.Fatalf("state %v, want limited", st)
	}
	te.tick()
	if got := te.stats.Link(guidEth).CapRx; got < 39e6 {
		t.Fatalf("capacity %.4g on the first tick after Up -> Limited, want 40e6 kept", got)
	}
	for range saturationTicks - 1 {
		te.clk.Add(time.Second)
		fl.AddRx(3125000)
		te.roundRTT(t, guidEth, model.RoundRUOnly, 300*time.Millisecond)
		te.tick()
	}
	te.capNear(t, guidEth, 25e6, "after saturationTicks queued ticks while Limited")
}
