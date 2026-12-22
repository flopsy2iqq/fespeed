package balancer

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

var confirmDst = netip.MustParseAddr("203.0.113.77")

func TestStableBindingFromConfirm(t *testing.T) {
	b, _ := newBalancer(t, model.ModeStable, upLink(linkA, 100), upLink(linkB, 100))
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Link != linkA || d.Reason != "bulk" {
		t.Fatalf("before Confirm: got %+v, want free choice %q", d, linkA)
	}
	b.Confirm("example.com", "www.example.com", linkB, confirmDst, 40*time.Millisecond)
	d := b.Choose(hostReq("example.com", "static.example.com"))
	if d.Link != linkB || d.Reason != "binding" || !d.Pinned || d.HedgeAfter != 0 {
		t.Fatalf("after Confirm: got %+v, want pinned binding to %q without hedge", d, linkB)
	}
	if !slices.Equal(d.Fallbacks, []model.LinkID{linkA}) {
		t.Errorf("fallbacks = %v, want [%s]", d.Fallbacks, linkA)
	}
}

func TestSubnetKeyBindsInStable(t *testing.T) {
	b, _ := newBalancer(t, model.ModeStable, upLink(linkA, 100), upLink(linkB, 20))
	b.Confirm("203.0.113.0/24", "", linkB, confirmDst, 0)
	if d := b.Choose(bulkReq("203.0.113.0/24")); d.Link != linkB || d.Reason != "binding" {
		t.Errorf("subnet key: got %+v, want binding to %q", d, linkB)
	}
}

func TestMaxModeDoesNotBind(t *testing.T) {
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 20))
	b.Confirm("example.com", "www.example.com", linkB, confirmDst, 40*time.Millisecond)
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Link != linkA || d.Reason == "binding" || d.Pinned {
		t.Errorf("max mode: got %+v, want unpinned free choice %q", d, linkA)
	}
	// Switching to Stable later does not resurrect a binding that was never made.
	b.SetMode(model.ModeStable)
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Reason == "binding" {
		t.Errorf("binding appeared after mode switch: %+v", d)
	}
}

func TestStableBindingUnusedInMaxAndBack(t *testing.T) {
	b, _ := newBalancer(t, model.ModeStable, upLink(linkA, 100), upLink(linkB, 20))
	b.Confirm("example.com", "www.example.com", linkB, confirmDst, 0)
	b.SetMode(model.ModeMax)
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Link != linkA || d.Reason != "bulk" || d.Pinned {
		t.Errorf("max mode with a Stable binding: got %+v, want free choice %q", d, linkA)
	}
	b.SetMode(model.ModeStable)
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Link != linkB || d.Reason != "binding" {
		t.Errorf("back in stable: got %+v, want the live binding to %q", d, linkB)
	}
}

func TestP2PFollowsBulkRule(t *testing.T) {
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 20))
	r := classReq(model.ClassP2P, "198.51.100.0/24")
	r.Proto = model.ProtoUDP
	if d := b.Choose(r); d.Link != linkA || d.Reason != "bulk" || d.Pinned {
		t.Fatalf("p2p: got %+v, want unpinned bulk choice %q", d, linkA)
	}
	b.Penalize("198.51.100.0/24", linkA)
	if d := b.Choose(r); d.Link != linkB || len(d.Fallbacks) != 0 {
		t.Errorf("p2p with a penalized pair: got %+v, want %q only", d, linkB)
	}
}

func TestCDNHostNotBoundInStable(t *testing.T) {
	b, _ := newBalancer(t, model.ModeStable, upLink(linkA, 100), upLink(linkB, 20))
	b.Confirm("steamcontent.com", "cache1-fra1.steamcontent.com", linkB, confirmDst, 0)
	d := b.Choose(hostReq("steamcontent.com", "cache2-fra1.steamcontent.com"))
	if d.Link != linkA || d.Reason != "bulk" || d.Pinned {
		t.Errorf("CDN host: got %+v, want free choice %q", d, linkA)
	}

	// A binding made by a sensitive flow is not used for a CDN host in Stable either.
	s := upLink(linkB, 20)
	s.SRTT = 5 * time.Millisecond
	b, _ = newBalancer(t, model.ModeStable, upLink(linkA, 100), s)
	b.Choose(classReq(model.ClassSensitive, "googlevideo.com"))
	d = b.Choose(hostReq("googlevideo.com", "rr1---sn-abc.googlevideo.com"))
	if d.Link != linkA || d.Reason == "binding" {
		t.Errorf("CDN host with sensitive binding: got %+v, want free choice %q", d, linkA)
	}
}

func TestSensitiveSiteBoundInMax(t *testing.T) {
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 20))
	d := b.Choose(hostReq("sberbank.ru", "online.sberbank.ru"))
	if d.Link != linkA || d.Reason != "sensitive-site" || !d.Pinned || d.HedgeAfter != 0 {
		t.Fatalf("sensitive site without binding: got %+v, want pinned %q by sensitive-site", d, linkA)
	}
	b.Confirm("sberbank.ru", "online.sberbank.ru", linkB, confirmDst, 30*time.Millisecond)
	d = b.Choose(hostReq("sberbank.ru", "www.sberbank.ru"))
	if d.Link != linkB || d.Reason != "binding" || !d.Pinned {
		t.Errorf("sensitive site after Confirm in max: got %+v, want pinned binding to %q", d, linkB)
	}
}

func TestBindingExpiresAndRenews(t *testing.T) {
	b, clk := newBalancer(t, model.ModeStable, upLink(linkA, 100), upLink(linkB, 20))
	b.Confirm("example.com", "www.example.com", linkB, confirmDst, 0)
	clk.Advance(9 * time.Minute)
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Reason != "binding" {
		t.Fatalf("at 9 min: got %+v, want binding", d)
	}
	b.Confirm("example.com", "www.example.com", linkB, confirmDst, 0) // renewed by a successful flow
	clk.Advance(9 * time.Minute)
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Link != linkB || d.Reason != "binding" {
		t.Fatalf("9 min after renewal: got %+v, want binding to %q", d, linkB)
	}
	clk.Advance(61 * time.Second)
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Reason == "binding" {
		t.Errorf("after 10 min without renewal: got %+v, want no binding", d)
	}
}

func TestBindingsDroppedWhenLinkLeavesUp(t *testing.T) {
	for _, s := range []model.LinkState{model.StateLimited, model.StateDown, model.StateProbing} {
		b, _ := newBalancer(t, model.ModeStable, upLink(linkA, 100), upLink(linkB, 20))
		b.Confirm("example.com", "www.example.com", linkA, confirmDst, 0)
		if d := b.Choose(hostReq("example.com", "www.example.com")); d.Reason != "binding" {
			t.Fatalf("%v: binding not made: %+v", s, d)
		}
		b.Update([]LinkView{withState(upLink(linkA, 100), s), upLink(linkB, 20)})
		if d := b.Choose(hostReq("example.com", "www.example.com")); d.Link != linkB || d.Reason == "binding" {
			t.Errorf("A %v: got %+v, want %q without binding", s, d, linkB)
		}
		b.Update([]LinkView{upLink(linkA, 100), upLink(linkB, 20)})
		if d := b.Choose(hostReq("example.com", "www.example.com")); d.Reason == "binding" {
			t.Errorf("A back Up after %v: got %+v, want the binding gone", s, d)
		}
	}
}

func TestForgottenLinkLosesBindingsAndPenalties(t *testing.T) {
	b, _ := newBalancer(t, model.ModeStable, upLink(linkA, 100), upLink(linkB, 20))
	b.Confirm("example.com", "www.example.com", linkB, confirmDst, 0)
	b.Penalize("other.com", linkA)
	b.Update([]LinkView{upLink(linkA, 100)})
	b.Update([]LinkView{upLink(linkA, 100), upLink(linkB, 20)})
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Reason == "binding" {
		t.Errorf("binding to a forgotten link survived: %+v", d)
	}
	b.Update([]LinkView{upLink(linkB, 20)})
	b.Update([]LinkView{upLink(linkA, 100), upLink(linkB, 20)})
	if d := b.Choose(hostReq("other.com", "www.other.com")); d.Link != linkA {
		t.Errorf("penalty of a forgotten link survived: %+v", d)
	}
}

func TestConfirmDoesNotStealLiveBinding(t *testing.T) {
	b, _ := newBalancer(t, model.ModeStable, upLink(linkA, 100), upLink(linkB, 20))
	b.Confirm("example.com", "www.example.com", linkB, confirmDst, 0)
	b.Confirm("example.com", "www.example.com", linkA, confirmDst, 0)
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Link != linkB || d.Reason != "binding" {
		t.Fatalf("a success on another link moved a healthy binding: %+v", d)
	}

	// A success on another link moves the binding away from a suspect link (spec 6.4).
	sus := upLink(linkB, 20)
	sus.Suspect = true
	b.Update([]LinkView{upLink(linkA, 100), sus})
	b.Confirm("example.com", "www.example.com", linkA, confirmDst, 0)
	b.Update([]LinkView{upLink(linkA, 100), upLink(linkB, 20)})
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Link != linkA || d.Reason != "binding" {
		t.Errorf("binding not moved off a suspect link: %+v", d)
	}
}

func TestConfirmIgnoresLinksThatAreNotUp(t *testing.T) {
	b, _ := newBalancer(t, model.ModeStable,
		withState(upLink(linkA, 100), model.StateLimited),
		withState(upLink(linkB, 20), model.StateLimited))
	b.Confirm("example.com", "www.example.com", linkB, confirmDst, 0)
	b.Confirm("example.com", "www.example.com", "{DDDDDDDD-0000-0000-0000-000000000004}", confirmDst, 0)
	b.Update([]LinkView{upLink(linkA, 100), upLink(linkB, 20)})
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Reason == "binding" {
		t.Errorf("binding made through a Limited or unknown link: %+v", d)
	}
}

func TestPenaltyHonoured(t *testing.T) {
	b, clk := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 20))
	b.Penalize("example.com", linkA)
	d := b.Choose(hostReq("example.com", "www.example.com"))
	if d.Link != linkB || slices.Contains(d.Fallbacks, linkA) || d.HedgeAfter != 0 {
		t.Fatalf("penalized pair: got %+v, want %q only, no hedge", d, linkB)
	}
	if d := b.Choose(hostReq("other.com", "www.other.com")); d.Link != linkA {
		t.Errorf("other key: got %+v, want %q", d, linkA)
	}
	clk.Advance(9 * time.Minute)
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Link != linkB {
		t.Errorf("penalty at 9 min: got %+v, want %q", d, linkB)
	}
	clk.Advance(61 * time.Second)
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Link != linkA {
		t.Errorf("penalty after 10 min: got %+v, want %q", d, linkA)
	}
}

func TestPenaltyKeepsSetWhenEveryLinkIsPenalized(t *testing.T) {
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 20))
	b.Penalize("example.com", linkA)
	b.Penalize("example.com", linkB)
	d := b.Choose(hostReq("example.com", "www.example.com"))
	if d.Link != linkA || !slices.Equal(d.Fallbacks, []model.LinkID{linkB}) {
		t.Errorf("all penalized: got %+v, want %q then %q", d, linkA, linkB)
	}
}

func TestPenaltyDropsBindingAndBlocksIt(t *testing.T) {
	b, _ := newBalancer(t, model.ModeStable, upLink(linkA, 100), upLink(linkB, 20))
	b.Confirm("example.com", "www.example.com", linkA, confirmDst, 0)
	b.Penalize("example.com", linkA)
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Link != linkB {
		t.Fatalf("penalized binding: got %+v, want %q", d, linkB)
	}
	b.Confirm("example.com", "www.example.com", linkA, confirmDst, 0) // late success on the penalized pair
	if d := b.Choose(hostReq("example.com", "www.example.com")); d.Link != linkB {
		t.Errorf("Confirm rebound a penalized pair: got %+v, want %q", d, linkB)
	}
}

func TestHedgeAfterForUnpinnedFlows(t *testing.T) {
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 20))
	d := b.Choose(bulkReq("example.com"))
	if d.Link != linkA || d.Pinned || d.HedgeAfter != 1200*time.Millisecond {
		t.Fatalf("nothing learned: got %+v, want unpinned hedge after 1.2 s", d)
	}
	if !slices.Equal(d.Fallbacks, []model.LinkID{linkB}) {
		t.Errorf("fallbacks = %v, want [%s]", d.Fallbacks, linkB)
	}

	b.Confirm("x.example", "", linkA, netip.MustParseAddr("203.0.113.200"), 500*time.Millisecond)
	if d := b.Choose(bulkReq("example.com")); d.HedgeAfter != 1500*time.Millisecond {
		t.Errorf("learned 500 ms for the /24: HedgeAfter %v, want 1.5 s", d.HedgeAfter)
	}
	r := bulkReq("example.com")
	r.Dst = netip.MustParseAddrPort("198.51.100.1:443")
	if d := b.Choose(r); d.HedgeAfter != 1200*time.Millisecond {
		t.Errorf("other /24: HedgeAfter %v, want 1.2 s", d.HedgeAfter)
	}
	b.Confirm("y.example", "", linkA, netip.MustParseAddr("198.51.100.9"), 50*time.Millisecond)
	if d := b.Choose(r); d.HedgeAfter != 1200*time.Millisecond {
		t.Errorf("learned 50 ms: HedgeAfter %v, want 1.2 s (200 ms floor)", d.HedgeAfter)
	}
}

func TestHedgeLearningIsAnAverage(t *testing.T) {
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 20))
	b.Confirm("x.example", "", linkA, confirmDst, 400*time.Millisecond)
	b.Confirm("x.example", "", linkA, confirmDst, 800*time.Millisecond)
	d := b.Choose(bulkReq("example.com"))
	if d.HedgeAfter <= 1400*time.Millisecond || d.HedgeAfter >= 1800*time.Millisecond {
		t.Errorf("HedgeAfter %v, want between 1.4 s and 1.8 s (EWMA of 400 and 800 ms)", d.HedgeAfter)
	}
	// The learned RTT belongs to the link it was measured on.
	b2, _ := newBalancer(t, model.ModeMax, upLink(linkB, 100), upLink(linkA, 20))
	b2.Confirm("x.example", "", linkA, confirmDst, 800*time.Millisecond)
	if d := b2.Choose(bulkReq("example.com")); d.Link != linkB || d.HedgeAfter != 1200*time.Millisecond {
		t.Errorf("RTT learned on A applied to B: %+v", d)
	}
}

func TestInvalidDestinationLearnsNothing(t *testing.T) {
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 20))
	b.Confirm("x.example", "", linkA, netip.Addr{}, 900*time.Millisecond)
	r := bulkReq("example.com")
	r.Dst = netip.AddrPort{}
	if d := b.Choose(r); d.Link != linkA || d.HedgeAfter != 1200*time.Millisecond {
		t.Errorf("invalid destination: got %+v, want hedge after 1.2 s", d)
	}
}

func TestRTTTableIsBounded(t *testing.T) {
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 20))
	for i := 0; i < rttCapacity+100; i++ {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1})
		b.Confirm(fmt.Sprintf("k%d", i), "", linkA, ip, 300*time.Millisecond)
	}
	b.mu.Lock()
	n := b.rtt.len()
	b.mu.Unlock()
	if n != rttCapacity {
		t.Errorf("rtt table holds %d entries, want %d", n, rttCapacity)
	}
	r := bulkReq("example.com")
	r.Dst = netip.MustParseAddrPort("10.0.0.1:443") // the oldest entry, evicted
	if d := b.Choose(r); d.HedgeAfter != 1200*time.Millisecond {
		t.Errorf("evicted entry still used: HedgeAfter %v", d.HedgeAfter)
	}
}

func TestPinnedFlowsHedgeOnlyWhenSuspectOrNotUp(t *testing.T) {
	sus := upLink(linkA, 100)
	sus.Suspect = true
	b, _ := newBalancer(t, model.ModeStable, upLink(linkA, 100), upLink(linkB, 20))
	b.Confirm("example.com", "www.example.com", linkA, confirmDst, 0)
	b.Update([]LinkView{sus, upLink(linkB, 20)})
	d := b.Choose(hostReq("example.com", "www.example.com"))
	if d.Link != linkA || !d.Pinned || d.HedgeAfter != time.Nanosecond {
		t.Errorf("binding to a suspect link: got %+v, want pinned with immediate hedge", d)
	}
	if d := b.Choose(classReq(model.ClassSensitive, "")); d.Link != linkA || d.HedgeAfter != time.Nanosecond {
		t.Errorf("sensitive on a suspect S: got %+v, want immediate hedge", d)
	}
	b.SetMode(model.ModeMax)
	if d := b.Choose(bulkReq("other.example")); d.Link != linkA || d.Pinned || d.HedgeAfter != time.Nanosecond {
		t.Errorf("unpinned on a suspect link: got %+v, want immediate hedge", d)
	}

	b.Update([]LinkView{sus})
	if d := b.Choose(bulkReq("other.example")); d.HedgeAfter != 0 {
		t.Errorf("single suspect candidate: got %+v, want no hedge", d)
	}

	// Pinned flows on a Limited link (no Up link at all) are hedged like any other.
	b.Update([]LinkView{withState(upLink(linkA, 100), model.StateLimited), withState(upLink(linkB, 20), model.StateLimited)})
	if d := b.Choose(classReq(model.ClassSensitive, "")); !d.Pinned || d.HedgeAfter != 1200*time.Millisecond {
		t.Errorf("sensitive on Limited S: got %+v, want hedge after 1.2 s", d)
	}
}

func TestHedgeWaitsLongerOnBusyHealthyLink(t *testing.T) {
	cases := []struct {
		name   string
		rx, tx float64 // Mbit/s on a 100/50 Mbit/s link
		want   time.Duration
	}{
		{"rx at half the capacity", 50, 0, 3 * time.Second},
		{"rx just under half", 49, 0, 1200 * time.Millisecond},
		{"tx at half the capacity", 0, 25, 3 * time.Second},
		{"tx just under half", 0, 24, 1200 * time.Millisecond},
	}
	for _, c := range cases {
		busy := upLink(linkA, 100)
		busy.RxBps, busy.TxBps, busy.ActiveBulk = c.rx*mbit, c.tx*mbit, 1
		b, _ := newBalancer(t, model.ModeMax, busy, upLink(linkB, 20))
		d := b.Choose(bulkReq("example.com"))
		if d.Link != linkA || d.HedgeAfter != c.want {
			t.Errorf("%s: got %+v, want %q with hedge after %v", c.name, d, linkA, c.want)
		}
	}

	busy := upLink(linkA, 100)
	busy.RxBps, busy.ActiveBulk = 60*mbit, 1

	// A learned connect RTT longer than the busy floor still counts.
	b, _ := newBalancer(t, model.ModeMax, busy, upLink(linkB, 20))
	b.Confirm("x.example", "", linkA, testDst.Addr(), 2500*time.Millisecond)
	if d := b.Choose(bulkReq("example.com")); d.Link != linkA || d.HedgeAfter != 3500*time.Millisecond {
		t.Errorf("busy link with 2.5 s learned: got %+v, want hedge after 3.5 s", d)
	}

	// A busy suspect link still hedges at once.
	sus := busy
	sus.Suspect = true
	b, _ = newBalancer(t, model.ModeMax, sus, upLink(linkB, 20))
	if d := b.Choose(bulkReq("example.com")); d.Link != linkA || d.HedgeAfter != time.Nanosecond {
		t.Errorf("busy suspect link: got %+v, want immediate hedge", d)
	}

	// Pinned flows on a busy, healthy Up link are not hedged.
	b, _ = newBalancer(t, model.ModeStable, busy, upLink(linkB, 20))
	if d := b.Choose(classReq(model.ClassSensitive, "game.example")); d.Link != linkA || d.HedgeAfter != 0 {
		t.Errorf("sensitive on a busy S: got %+v, want no hedge", d)
	}
}

// TestNoStableBindingWhileACapacityIsMeasured (spec 6.3 "Замер", 6.5): on a
// cold start every source sits at the 5 Mbit/s floor until its first speed
// measurement ends, so the first download of a site lands on the primary by
// the tie-break even when another source is far faster. A Stable binding made
// then would keep the site on the slow source for 10 minutes and more (each
// flow through it renews it). While an Up source is still measuring, Confirm
// therefore binds no bulk key; sensitive sites are still bound.
func TestNoStableBindingWhileACapacityIsMeasured(t *testing.T) {
	eth := primaryView(upLink(linkA, 5))
	phone := upLink(linkB, 5)
	phone.Measuring = true
	b, _ := newBalancer(t, model.ModeStable, eth, phone)

	d := b.Choose(hostReq("dl.example", "www.dl.example"))
	if d.Link != linkA || d.Reason != ReasonBulk {
		t.Fatalf("cold start: got %+v, want the primary %q by bulk", d, linkA)
	}
	b.Confirm("dl.example", "www.dl.example", linkA, confirmDst, 30*time.Millisecond)
	if d := b.Choose(hostReq("dl.example", "www.dl.example")); d.Reason == ReasonBinding {
		t.Fatalf("while the phone is measured: got %+v, want no binding", d)
	}
	// Sensitive sites keep their binding rule: they need one IP at once.
	b.Confirm("sberbank.ru", "online.sberbank.ru", linkA, confirmDst, 30*time.Millisecond)
	if d := b.Choose(hostReq("sberbank.ru", "www.sberbank.ru")); d.Link != linkA || d.Reason != ReasonBinding {
		t.Errorf("sensitive site while measuring: got %+v, want the binding to %q", d, linkA)
	}
	// A source that is measured but not Up does not hold bindings back.
	b.Update([]LinkView{eth, withState(phone, model.StateLimited)})
	b.Confirm("other.example", "www.other.example", linkA, confirmDst, 30*time.Millisecond)
	if d := b.Choose(hostReq("other.example", "www.other.example")); d.Link != linkA || d.Reason != ReasonBinding {
		t.Errorf("only a Limited source measuring: got %+v, want the binding to %q", d, linkA)
	}

	// The measurement shows 40 Mbit/s: the next flow of the site goes to
	// the phone and binds there.
	phone.Measuring, phone.CapRxBps = false, 40*mbit
	b.Update([]LinkView{eth, phone})
	d = b.Choose(hostReq("dl.example", "www.dl.example"))
	if d.Link != linkB || d.Reason != ReasonBulk {
		t.Fatalf("after the measurement: got %+v, want the phone %q by bulk", d, linkB)
	}
	b.Confirm("dl.example", "www.dl.example", linkB, confirmDst, 60*time.Millisecond)
	if d := b.Choose(hostReq("dl.example", "www.dl.example")); d.Link != linkB || d.Reason != ReasonBinding {
		t.Errorf("after the measurement: got %+v, want the binding to %q", d, linkB)
	}
}
