package stats

import (
	"math"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

const (
	linkA model.LinkID = "{AAAAAAAA-0000-0000-0000-000000000001}"
	linkB model.LinkID = "{BBBBBBBB-0000-0000-0000-000000000002}"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func near(a, b float64) bool { return math.Abs(a-b) <= 1e-6*math.Max(1, math.Abs(b)) }

func meta(class model.FlowClass, link model.LinkID, port uint16) FlowMeta {
	return FlowMeta{
		Proto: model.ProtoTCP,
		Src:   netip.AddrPortFrom(netip.MustParseAddr("172.19.0.1"), port),
		Dst:   netip.MustParseAddrPort("93.184.216.34:443"),
		Class: class,
		Link:  link,
	}
}

func TestRates(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 50000))

	f.AddRx(125000) // 1 Mbit
	f.AddTx(12500)  // 0.1 Mbit
	clk.Advance(time.Second)
	r.Tick()
	l := r.Link(linkA)
	if !near(l.Rx1, 1e6) || !near(l.Rx3, 1e6) {
		t.Fatalf("after 1 s: Rx1=%v Rx3=%v, want 1e6", l.Rx1, l.Rx3)
	}
	if !near(l.Tx1, 1e5) || !near(l.Tx3, 1e5) {
		t.Fatalf("after 1 s: Tx1=%v Tx3=%v, want 1e5", l.Tx1, l.Tx3)
	}

	f.AddRx(250000)
	clk.Advance(time.Second)
	r.Tick()
	l = r.Link(linkA)
	if !near(l.Rx1, 2e6) || !near(l.Rx3, 1.5e6) {
		t.Fatalf("after 2 s: Rx1=%v Rx3=%v, want 2e6, 1.5e6", l.Rx1, l.Rx3)
	}

	clk.Advance(time.Second)
	r.Tick()
	l = r.Link(linkA)
	if !near(l.Rx1, 0) || !near(l.Rx3, 1e6) {
		t.Fatalf("after 3 s: Rx1=%v Rx3=%v, want 0, 1e6", l.Rx1, l.Rx3)
	}

	clk.Advance(time.Second)
	r.Tick()
	l = r.Link(linkA)
	if want := 250000.0 * 8 / 3; !near(l.Rx3, want) {
		t.Fatalf("after 4 s: Rx3=%v, want %v", l.Rx3, want)
	}
}

func TestCapacityInitialAndGrowth(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	// A fresh link starts at the floor: an untested link must not look as
	// fast as a busy link that already proved more.
	if l := r.Link(linkA); l.CapRx != 1e6 || l.CapTx != 1e6 {
		t.Fatalf("initial capacity = %v/%v, want 1e6", l.CapRx, l.CapTx)
	}
	f := r.StartFlow(meta(model.ClassBulk, linkA, 50000))
	f.AddRx(30e6 / 8) // 30 Mbit in one second
	f.AddTx(25e6 / 8)
	clk.Advance(time.Second)
	r.Tick()
	if l := r.Link(linkA); !near(l.CapRx, 30e6) || !near(l.CapTx, 25e6) {
		t.Fatalf("capacity = %v/%v, want 30e6/25e6", l.CapRx, l.CapTx)
	}
}

func TestCapacityDecay(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 50000))
	f.AddRx(20e6 / 8) // 20 Mbit in one second raises the estimate to 20e6
	f.AddTx(20e6 / 8)
	clk.Advance(time.Second)
	r.Tick()
	// 60 idle ticks of 1 s: 20e6 * 0.98^(60*(1/60)) = 19.6e6.
	for i := 0; i < 60; i++ {
		clk.Advance(time.Second)
		r.Tick()
	}
	if l := r.Link(linkA); !near(l.CapRx, 19.6e6) || !near(l.CapTx, 19.6e6) {
		t.Fatalf("capacity after 60 s idle = %v/%v, want 19.6e6", l.CapRx, l.CapTx)
	}
	// One tick after 10 minutes: 19.6e6 * 0.98^10.
	clk.Advance(10 * time.Minute)
	r.Tick()
	if l, want := r.Link(linkA), 19.6e6*math.Pow(0.98, 10); !near(l.CapRx, want) {
		t.Fatalf("capacity after 10 more minutes = %v, want %v", l.CapRx, want)
	}
	// The floor is 5 Mbit/s.
	clk.Advance(48 * time.Hour)
	r.Tick()
	if l := r.Link(linkA); l.CapRx != 1e6 || l.CapTx != 1e6 {
		t.Fatalf("capacity floor = %v/%v, want 1e6", l.CapRx, l.CapTx)
	}
}

// rateFor feeds rx and tx bits/s into f for n ticks of 1 s.
func rateFor(clk *fakeClock, r *Registry, f *Flow, rxBps, txBps float64, n int) {
	for i := 0; i < n; i++ {
		f.AddRx(int(rxBps / 8))
		f.AddTx(int(txBps / 8))
		clk.Advance(time.Second)
		r.Tick()
	}
}

func TestSaturatedLowersEstimateAtOnce(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 50000))
	rateFor(clk, r, f, 30e6, 30e6, 1) // the estimate learns 30 Mbit/s
	rateFor(clk, r, f, 8e6, 2e6, 12)  // then 8 down, 2 up for longer than the 10 s peak window
	l := r.Link(linkA)
	if l.CapRx < 29e6 || l.CapTx < 29e6 {
		t.Fatalf("setup: capacity = %v/%v, want about 30e6", l.CapRx, l.CapTx)
	}
	if !near(l.Rx3, 8e6) || !near(l.Tx3, 2e6) {
		t.Fatalf("setup: Rx3/Tx3 = %v/%v, want 8e6/2e6", l.Rx3, l.Tx3)
	}

	r.Saturated(linkA, true)
	l = r.Link(linkA)
	if !near(l.CapRx, 8e6) {
		t.Fatalf("CapRx after Saturated(rx) = %v, want the 10 s peak 8e6", l.CapRx)
	}
	if l.CapTx < 29e6 {
		t.Fatalf("Saturated(rx) touched CapTx: %v", l.CapTx)
	}

	// The upload estimate drops to its 3 s rate, which is above the floor.
	r.Saturated(linkA, false)
	if l = r.Link(linkA); !near(l.CapTx, 2e6) || !near(l.CapRx, 8e6) {
		t.Fatalf("after Saturated(tx) capacity = %v/%v, want 8e6/2e6", l.CapRx, l.CapTx)
	}

	// The normal rule continues: a higher rate raises the estimate again.
	rateFor(clk, r, f, 12e6, 2e6, 3)
	if l = r.Link(linkA); !near(l.CapRx, 12e6) {
		t.Fatalf("CapRx after 3 s at 12 Mbit/s = %v, want 12e6", l.CapRx)
	}
}

// TestSetMeasuredSeedsReceiveCapacity: an active measurement replaces the
// receive estimate at once, so a cold link that proved 40 Mbit/s no longer
// sits at the floor next to a 5 Mbit/s one. The upload estimate is not
// measured and stays.
func TestSetMeasuredSeedsReceiveCapacity(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	r.AddLink(linkB)

	r.SetMeasured(linkA, 40e6)
	if l := r.Link(linkA); l.CapRx != 40e6 || l.CapTx != 1e6 {
		t.Fatalf("after SetMeasured(40e6) capacity = %v/%v, want 40e6/1e6", l.CapRx, l.CapTx)
	}
	if l := r.Link(linkB); l.CapRx != 1e6 {
		t.Fatalf("SetMeasured touched another link: %v", l.CapRx)
	}

	// A slow source keeps its measurement; below 1 Mbit/s it stops at the floor.
	r.SetMeasured(linkB, 1.5e6)
	if l := r.Link(linkB); l.CapRx != 1.5e6 {
		t.Fatalf("after SetMeasured(1.5e6) CapRx = %v, want 1.5e6", l.CapRx)
	}
	r.SetMeasured(linkB, 0.4e6)
	if l := r.Link(linkB); l.CapRx != 1e6 {
		t.Fatalf("after SetMeasured(0.4e6) CapRx = %v, want the floor 1e6", l.CapRx)
	}

	// A fresh measurement replaces an older, higher estimate.
	f := r.StartFlow(meta(model.ClassBulk, linkB, 50000))
	rateFor(clk, r, f, 30e6, 0, 1)
	if l := r.Link(linkB); !near(l.CapRx, 30e6) {
		t.Fatalf("setup: CapRx = %v, want 30e6", l.CapRx)
	}
	r.SetMeasured(linkB, 12e6)
	if l := r.Link(linkB); l.CapRx != 12e6 {
		t.Fatalf("after SetMeasured(12e6) CapRx = %v, want 12e6", l.CapRx)
	}
}

// TestSetMeasuredThenNormalRules: after a measurement the estimate decays
// 2 %/min while idle and rises with a higher rate, as always.
func TestSetMeasuredThenNormalRules(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	r.SetMeasured(linkA, 40e6)
	for range 60 {
		clk.Advance(time.Second)
		r.Tick()
	}
	if l := r.Link(linkA); !near(l.CapRx, 40e6*0.98) {
		t.Fatalf("CapRx a minute after the measurement = %v, want %v", l.CapRx, 40e6*0.98)
	}
	f := r.StartFlow(meta(model.ClassBulk, linkA, 50000))
	rateFor(clk, r, f, 50e6, 0, 3)
	if l := r.Link(linkA); !near(l.CapRx, 50e6) {
		t.Fatalf("CapRx after 3 s at 50 Mbit/s = %v, want 50e6", l.CapRx)
	}
}

func TestSetMeasuredUnknownLink(t *testing.T) {
	r := New(newClock().Now)
	r.SetMeasured(linkA, 40e6)
	if l := r.Link(linkA); l != (LinkRates{}) {
		t.Fatalf("SetMeasured created an unknown link: %+v", l)
	}
}

// TestSetMeasuredIgnoresNonFinite: a broken rate must not poison the
// estimate the balancer compares.
func TestSetMeasuredIgnoresNonFinite(t *testing.T) {
	r := New(newClock().Now)
	r.AddLink(linkA)
	r.SetMeasured(linkA, 20e6)
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		r.SetMeasured(linkA, v)
		if l := r.Link(linkA); l.CapRx != 20e6 {
			t.Fatalf("after SetMeasured(%v) CapRx = %v, want 20e6 kept", v, l.CapRx)
		}
	}
}

func TestSaturatedUnknownLink(t *testing.T) {
	r := New(newClock().Now)
	r.Saturated(linkA, true)
	r.Saturated(linkA, false)
	if l := r.Link(linkA); l != (LinkRates{}) {
		t.Fatalf("Saturated created an unknown link: %+v", l)
	}
}

func TestActiveBulk(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	bulk := r.StartFlow(meta(model.ClassBulk, linkA, 1))
	p2p := r.StartFlow(meta(model.ClassP2P, linkA, 2))
	small := r.StartFlow(meta(model.ClassBulk, linkA, 3))
	sens := r.StartFlow(meta(model.ClassSensitive, linkA, 4))

	clk.Advance(500 * time.Millisecond)
	bulk.AddRx(1500)
	p2p.AddRx(1500)
	small.AddRx(900)
	sens.AddRx(5000)
	clk.Advance(500 * time.Millisecond)
	r.Tick()
	if got := r.Link(linkA).ActiveBulk; got != 2 {
		t.Fatalf("ActiveBulk = %d, want 2 (bulk and p2p over 1 KB)", got)
	}
	// Nothing more arrives: still active while the 1.5 KB is inside the 5 s window.
	for i := 2; i <= 5; i++ {
		clk.Advance(time.Second)
		r.Tick()
	}
	if got := r.Link(linkA).ActiveBulk; got != 2 {
		t.Fatalf("ActiveBulk at 5 s = %d, want 2", got)
	}
	clk.Advance(time.Second)
	r.Tick()
	if got := r.Link(linkA).ActiveBulk; got != 0 {
		t.Fatalf("ActiveBulk at 6 s = %d, want 0", got)
	}
	// Small amounts that add up to more than 1 KB within 5 s count.
	for i := 0; i < 3; i++ {
		small.AddRx(400)
		clk.Advance(time.Second)
		r.Tick()
	}
	if got := r.Link(linkA).ActiveBulk; got != 1 {
		t.Fatalf("ActiveBulk after 1.2 KB in 3 s = %d, want 1", got)
	}
}

func TestLinkFlowCounts(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	r.AddLink(linkB)
	r.StartFlow(meta(model.ClassBulk, linkA, 1))
	r.StartFlow(meta(model.ClassSensitive, linkA, 2))
	r.StartFlow(meta(model.ClassSensitive, linkA, 3))
	r.StartFlow(meta(model.ClassP2P, linkB, 4))
	local := r.StartFlow(meta(model.ClassLocal, linkB, 5))

	if l := r.Link(linkA); l.Flows != 3 || l.Sensitive != 2 {
		t.Fatalf("link A Flows=%d Sensitive=%d, want 3/2", l.Flows, l.Sensitive)
	}
	if l := r.Link(linkB); l.Flows != 2 || l.Sensitive != 0 {
		t.Fatalf("link B Flows=%d Sensitive=%d, want 2/0", l.Flows, l.Sensitive)
	}
	if s, b := r.Counts(); s != 2 || b != 2 {
		t.Fatalf("Counts = %d/%d, want 2 sensitive, 2 bulk (p2p included, local excluded)", s, b)
	}
	local.End()
	if l := r.Link(linkB); l.Flows != 1 {
		t.Fatalf("link B Flows after End = %d, want 1", l.Flows)
	}
}

func TestLastRx(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 1))
	if !f.LastRx().IsZero() || !r.Link(linkA).LastRx.IsZero() {
		t.Fatalf("LastRx must be zero before any byte")
	}
	clk.Advance(1500 * time.Millisecond)
	want := clk.Now()
	f.AddRx(10)
	clk.Advance(time.Second)
	f.AddTx(10) // tx does not touch LastRx
	if got := f.LastRx(); !got.Equal(want) {
		t.Fatalf("flow LastRx = %v, want %v", got, want)
	}
	if got := r.Link(linkA).LastRx; !got.Equal(want) {
		t.Fatalf("link LastRx = %v, want %v", got, want)
	}
	// The registry answers the same without walking the flows; an unknown
	// link has none.
	if got := r.LastRx(linkA); !got.Equal(want) {
		t.Fatalf("Registry.LastRx = %v, want %v", got, want)
	}
	if got := r.LastRx(linkB); !got.IsZero() {
		t.Fatalf("Registry.LastRx of an unknown link = %v, want zero", got)
	}
}

func TestLastRxKeepsMonotonicClock(t *testing.T) {
	// health compares LastRx with the engine's time.Now(); without a
	// monotonic reading that comparison falls back to the wall clock and a
	// clock step would hide or fake passive liveness.
	r := New(time.Now)
	r.AddLink(linkA)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 1))
	before := time.Now()
	f.AddRx(10)
	for name, got := range map[string]time.Time{"flow": f.LastRx(), "link": r.Link(linkA).LastRx} {
		if !strings.Contains(got.String(), " m=") {
			t.Fatalf("%s LastRx %v has no monotonic clock reading", name, got)
		}
		if got.Before(before) || got.After(time.Now()) {
			t.Fatalf("%s LastRx %v outside the AddRx call", name, got)
		}
	}
}

func TestUnknownLink(t *testing.T) {
	r := New(newClock().Now)
	if l := r.Link(linkA); l != (LinkRates{}) {
		t.Fatalf("unknown link = %+v, want zero", l)
	}
	// A flow on an unknown link still counts its own bytes.
	f := r.StartFlow(meta(model.ClassBulk, linkA, 1))
	f.AddRx(100)
	if f.RxBytes() != 100 {
		t.Fatalf("RxBytes = %d, want 100", f.RxBytes())
	}
}

func TestRemoveAndReAddLink(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 1))
	r.RemoveLink(linkA)
	if l := r.Link(linkA); l != (LinkRates{}) {
		t.Fatalf("removed link = %+v, want zero", l)
	}
	r.AddLink(linkA)
	f.AddRx(125000)
	clk.Advance(time.Second)
	r.Tick()
	if l := r.Link(linkA); !near(l.Rx1, 1e6) {
		t.Fatalf("re-added link Rx1 = %v, want 1e6 (live flows reattached)", l.Rx1)
	}
}

func TestAddLinkTwiceKeepsState(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 1))
	f.AddRx(30e6 / 8)
	clk.Advance(time.Second)
	r.Tick()
	r.AddLink(linkA)
	if l := r.Link(linkA); !near(l.CapRx, 30e6) {
		t.Fatalf("AddLink of a known link reset it: CapRx = %v", l.CapRx)
	}
}

// TestActiveSensitive: ActiveSensitive counts the sensitive flows of a link
// that received more than 1 KB within the last 5 s, like ActiveBulk does for
// bulk flows: a game or a call in progress, not a messenger's idle socket.
func TestActiveSensitive(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	r.AddLink(linkB)
	game := r.StartFlow(meta(model.ClassSensitive, linkA, 1))
	idle := r.StartFlow(meta(model.ClassSensitive, linkA, 2))
	bulk := r.StartFlow(meta(model.ClassBulk, linkA, 3))
	other := r.StartFlow(meta(model.ClassSensitive, linkB, 4))

	clk.Advance(500 * time.Millisecond)
	game.AddRx(1500)
	idle.AddRx(100)
	bulk.AddRx(5000)
	clk.Advance(500 * time.Millisecond)
	r.Tick()
	if got := r.Link(linkA); got.ActiveSensitive != 1 || got.Sensitive != 2 {
		t.Fatalf("ActiveSensitive %d of %d sensitive flows, want 1 of 2", got.ActiveSensitive, got.Sensitive)
	}
	if got := r.Link(linkB).ActiveSensitive; got != 0 {
		t.Fatalf("idle link: ActiveSensitive %d, want 0", got)
	}
	for range 5 {
		clk.Advance(time.Second)
		r.Tick()
	}
	if got := r.Link(linkA).ActiveSensitive; got != 0 {
		t.Fatalf("6 s after the last byte: ActiveSensitive %d, want 0", got)
	}
	other.End()
}

// TestSaturatedUsesRecentPeak: a saturated link's estimate drops to the peak
// 3 s rate of the last 10 s, not to a momentary trough of a bursty download.
func TestSaturatedUsesRecentPeak(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	f := r.StartFlow(FlowMeta{Link: linkA, Class: model.ClassBulk})
	defer f.End()
	for _, n := range []int{2e6, 2e6, 2e6, 2e6, 1e6, 250000, 250000} { // 16 Mbit/s, then a trough
		clk.Advance(time.Second)
		f.AddRx(n)
		r.Tick()
	}
	r.Saturated(linkA, true)
	if l := r.Link(linkA); l.CapRx < 15e6 {
		t.Fatalf("CapRx %.4g after Saturated in a trough, want the recent peak (about 16e6)", l.CapRx)
	}
	for range 11 { // ten seconds at 2 Mbit/s: the old peak leaves the window
		clk.Advance(time.Second)
		f.AddRx(250000)
		r.Tick()
	}
	r.Saturated(linkA, true)
	if l := r.Link(linkA); !near(l.CapRx, 2e6) {
		t.Fatalf("CapRx %.4g after ten slow seconds, want 2e6", l.CapRx)
	}
}

// TestSaturatedNeverRaisesEstimate: Saturated only lowers the estimate. A
// measurement below a 3 s peak still in the window is the newest evidence;
// a queue right after it must not lift the estimate back to the older peak.
func TestSaturatedNeverRaisesEstimate(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 50000))
	defer f.End()
	rateFor(clk, r, f, 16e6, 0, 4) // 16 Mbit/s down
	rateFor(clk, r, f, 0, 0, 3)    // idle: the 3 s rate is 0, the peak window still holds 16e6
	r.SetMeasured(linkA, 5e6)
	r.Saturated(linkA, true)
	if l := r.Link(linkA); !near(l.CapRx, 5e6) {
		t.Fatalf("CapRx %.4g after Saturated, want the measured 5e6 kept", l.CapRx)
	}
}

// TestReAddedLinkForgetsItsPeak: a link removed and added again starts with
// an empty peak window, so a saturation before its first busy tick drops the
// estimate to the floor, not to the peak of its earlier life.
func TestReAddedLinkForgetsItsPeak(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 50000))
	defer f.End()
	rateFor(clk, r, f, 16e6, 0, 4)
	r.RemoveLink(linkA)
	r.AddLink(linkA)
	r.SetMeasured(linkA, 40e6)
	r.Saturated(linkA, true)
	if l := r.Link(linkA); l.CapRx != minCapBps {
		t.Fatalf("CapRx %.4g after Saturated on a re-added link, want the floor %v", l.CapRx, minCapBps)
	}
}
