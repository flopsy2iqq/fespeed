package balancer

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// burst makes n bulk choices for distinct keys, gap apart, and counts links.
func burst(b *Balancer, clk *fakeClock, n int, gap time.Duration) map[model.LinkID]int {
	counts := map[model.LinkID]int{}
	for i := 0; i < n; i++ {
		d := b.Choose(bulkReq(fmt.Sprintf("site%d.example", i)))
		counts[d.Link]++
		clk.Advance(gap)
	}
	return counts
}

func TestBurstOf16SplitsByCapacityRatio(t *testing.T) {
	for _, mode := range []model.Mode{model.ModeMax, model.ModeStable} {
		b, clk := newBalancer(t, mode, upLink(linkA, 100), upLink(linkB, 20))
		counts := burst(b, clk, 16, 6*time.Millisecond) // 16 flows within 100 ms
		t.Logf("mode %s: A=%d B=%d", mode, counts[linkA], counts[linkB])
		// 100:20 Mbit/s -> 13.3 : 2.7.
		if counts[linkB] < 2 || counts[linkB] > 4 || counts[linkA]+counts[linkB] != 16 {
			t.Errorf("mode %s: burst split %v, want about 13/3", mode, counts)
		}
	}
}

func TestBurstOf50IsNotHerded(t *testing.T) {
	b, clk := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 20))
	counts := burst(b, clk, 50, 2*time.Millisecond) // a page load: 50 flows in 100 ms
	t.Logf("A=%d B=%d", counts[linkA], counts[linkB])
	// 100:20 Mbit/s -> 41.7 : 8.3.
	if counts[linkB] < 6 || counts[linkB] > 11 {
		t.Errorf("burst of 50 split %v, want about 42/8", counts)
	}
}

func TestBurstSplitsAcrossThreeLinks(t *testing.T) {
	b, clk := newBalancer(t, model.ModeMax, upLink(linkA, 50), upLink(linkB, 50), upLink(linkC, 50))
	counts := burst(b, clk, 30, 3*time.Millisecond)
	for _, id := range []model.LinkID{linkA, linkB, linkC} {
		if counts[id] < 9 || counts[id] > 11 {
			t.Errorf("equal links split %v, want about 10 each", counts)
			break
		}
	}
}

func TestFasterLinkWins100of60vs20of10(t *testing.T) {
	slow := upLink(linkB, 20)
	slow.RxBps, slow.ActiveBulk = 10*mbit, 1
	fast := upLink(linkA, 100)
	fast.RxBps, fast.ActiveBulk = 60*mbit, 2
	// The slow link is listed first so the index tie-break cannot help the fast one.
	b, _ := newBalancer(t, model.ModeMax, slow, fast)
	d := b.Choose(bulkReq("example.com"))
	if d.Link != linkA || d.Reason != "bulk" {
		t.Fatalf("got %+v, want %q by reason bulk", d, linkA)
	}
	if !slices.Equal(d.Fallbacks, []model.LinkID{linkB}) {
		t.Errorf("fallbacks = %v, want [%s]", d.Fallbacks, linkB)
	}
}

func TestLinkAtPeakWithLowRTTStaysEligible(t *testing.T) {
	other := upLink(linkB, 55)
	peak := upLink(linkA, 100)
	peak.RxBps, peak.ActiveBulk = 98*mbit, 1 // >= 0.95 cap, RTT near its minimum

	b, _ := newBalancer(t, model.ModeMax, other, peak)
	if d := b.Choose(bulkReq("example.com")); d.Link != linkA {
		t.Errorf("unqueued link at its peak: got %+v, want %q (1.25 cap: E 62.5 vs 55)", d, linkA)
	}

	// The same rate with a queue (srtt > min_rtt + 30 ms) is a real limit: E 50 vs 55.
	peak.SRTT = 80 * time.Millisecond
	b, _ = newBalancer(t, model.ModeMax, other, peak)
	if d := b.Choose(bulkReq("example.com")); d.Link != linkB {
		t.Errorf("queued link at its peak: got %+v, want %q", d, linkB)
	}
}

func TestTieWithinFivePercent(t *testing.T) {
	// Within 5 % the higher effective capacity wins first, even with more flows.
	busy := upLink(linkA, 100)
	busy.ActiveBulk = 1 // E = max(100, 50) = 100
	b, _ := newBalancer(t, model.ModeMax, upLink(linkB, 97), busy)
	if d := b.Choose(bulkReq("example.com")); d.Link != linkA {
		t.Errorf("within 5%%: got %q, want the higher capacity %q", d.Link, linkA)
	}

	// Equal capacities: fewer active flows, then the lower index.
	b, _ = newBalancer(t, model.ModeMax, busy, upLink(linkB, 100))
	if d := b.Choose(bulkReq("example.com")); d.Link != linkB {
		t.Errorf("equal capacity: got %q, want the link with fewer active flows %q", d.Link, linkB)
	}
	b, _ = newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 100))
	if d := b.Choose(bulkReq("example.com")); d.Link != linkA {
		t.Errorf("equal capacity and active: got %q, want the lower index %q", d.Link, linkA)
	}
	b, _ = newBalancer(t, model.ModeMax, upLink(linkB, 100), upLink(linkA, 100))
	if d := b.Choose(bulkReq("example.com")); d.Link != linkB {
		t.Errorf("equal capacity and active: got %q, want the lower index %q", d.Link, linkB)
	}

	b, _ = newBalancer(t, model.ModeMax, upLink(linkB, 94), upLink(linkA, 100))
	if d := b.Choose(bulkReq("example.com")); d.Link != linkA {
		t.Errorf("6%% apart: got %q, want the larger %q", d.Link, linkA)
	}
}

func primaryView(v LinkView) LinkView {
	v.Primary = true
	return v
}

// TestTiePrefersPrimaryBeforeFewerFlows (spec 6.3): rates within 5 % count
// as equal; then the higher effective capacity wins, then the primary
// source, then fewer active flows, then the lower link number.
func TestTiePrefersPrimaryBeforeFewerFlows(t *testing.T) {
	// Equal capacity and rate: the primary beats the lower link number.
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 40), primaryView(upLink(linkB, 40)))
	d := b.Choose(bulkReq("example.com"))
	if d.Link != linkB || d.Reason != ReasonBulk {
		t.Errorf("equal links: got %+v, want the primary %q by bulk", d, linkB)
	}
	if !slices.Equal(d.Fallbacks, []model.LinkID{linkA}) {
		t.Errorf("fallbacks = %v, want [%s]", d.Fallbacks, linkA)
	}

	// The primary also beats a link with fewer active flows while the
	// rates are within 5 %: E = max(40 - 1, 40 / 2) = 39 against 40.
	busy := primaryView(upLink(linkB, 40))
	busy.ActiveBulk, busy.RxBps = 1, 1*mbit
	b, _ = newBalancer(t, model.ModeMax, upLink(linkA, 40), busy)
	if d := b.Choose(bulkReq("example.com")); d.Link != linkB {
		t.Errorf("primary with one more flow, rates within 5 %%: got %q, want the primary %q", d.Link, linkB)
	}

	// The higher effective capacity still comes first: 42 against 40 is
	// within 5 %, and the faster link wins over the primary.
	b, _ = newBalancer(t, model.ModeMax, primaryView(upLink(linkA, 40)), upLink(linkB, 42))
	if d := b.Choose(bulkReq("example.com")); d.Link != linkB {
		t.Errorf("faster link within 5 %%: got %q, want the faster %q", d.Link, linkB)
	}

	// Outside the 5 % band the expected rate decides: E 20 against 40.
	loaded := primaryView(upLink(linkB, 40))
	loaded.ActiveBulk, loaded.RxBps = 1, 30*mbit
	b, _ = newBalancer(t, model.ModeMax, upLink(linkA, 40), loaded)
	if d := b.Choose(bulkReq("example.com")); d.Link != linkA {
		t.Errorf("loaded primary: got %q, want the idle %q", d.Link, linkA)
	}

	// Without a primary among the tied links, fewer flows and the link
	// number decide as before.
	two := upLink(linkA, 40)
	two.ActiveBulk, two.RxBps = 1, 1*mbit
	b, _ = newBalancer(t, model.ModeMax, two, upLink(linkB, 40), primaryView(upLink(linkC, 5)))
	if d := b.Choose(bulkReq("example.com")); d.Link != linkB {
		t.Errorf("no primary in the tie: got %q, want the link with fewer flows %q", d.Link, linkB)
	}
}

// TestColdStartBulkGoesToPrimary is the reported cold start: every source
// sits at the 5 Mbit/s floor with an unconfirmed capacity, so their rates
// are exactly equal. The first download must not land on the lower link
// number by accident: the primary wins, and in Stable mode the binding then
// keeps the site there.
func TestColdStartBulkGoesToPrimary(t *testing.T) {
	for _, mode := range []model.Mode{model.ModeStable, model.ModeMax} {
		b, _ := newBalancer(t, mode, upLink(linkA, 5), primaryView(upLink(linkB, 5)))
		d := b.Choose(hostReq("dl.example", "www.dl.example"))
		if d.Link != linkB || d.Reason != ReasonBulk {
			t.Fatalf("mode %s: cold start got %+v, want the primary %q by bulk", mode, d, linkB)
		}
		if mode != model.ModeStable {
			continue
		}
		b.Confirm("dl.example", "www.dl.example", d.Link, confirmDst, 30*time.Millisecond)
		if d := b.Choose(hostReq("dl.example", "www.dl.example")); d.Link != linkB || d.Reason != ReasonBinding {
			t.Errorf("mode %s: the next flow of the site got %+v, want the binding to %q", mode, d, linkB)
		}
	}

	// Views without any capacity (the 20 Mbit/s default) tie the same way.
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 0), upLink(linkB, 0), primaryView(upLink(linkC, 0)))
	if d := b.Choose(bulkReq("dl.example")); d.Link != linkC {
		t.Errorf("unmeasured links: got %+v, want the primary %q", d, linkC)
	}

	// Once a measurement gives the other source more, it wins.
	b, _ = newBalancer(t, model.ModeStable, primaryView(upLink(linkA, 5)), upLink(linkB, 40))
	if d := b.Choose(hostReq("dl.example", "www.dl.example")); d.Link != linkB {
		t.Errorf("measured 40 against the primary's 5: got %+v, want %q", d, linkB)
	}
}

func TestBulkPrefersFasterLinkUntilItsShareDrops(t *testing.T) {
	// A: 40 Mbit/s carrying downloads at 38 Mbit/s with a queue; B: 5 Mbit/s, idle.
	// A keeps new flows while 40/(a+1) is within 5 % of B's 5 Mbit/s.
	for active := 1; active <= 10; active++ {
		fast := upLink(linkA, 40)
		fast.RxBps, fast.ActiveBulk, fast.SRTT = 38*mbit, active, 80*time.Millisecond
		slow := upLink(linkB, 5)
		// The slow link is listed first so the index tie-break cannot help the fast one.
		b, _ := newBalancer(t, model.ModeMax, slow, fast)
		want := linkA
		if active >= 8 { // 40/9 = 4.4 < 0.95 * 5
			want = linkB
		}
		if d := b.Choose(bulkReq("dl.example")); d.Link != want || d.Reason != "bulk" {
			t.Errorf("%d active on A: got %+v, want %q by bulk", active, d, want)
		}
	}

	// An unmeasured link at the 20 Mbit/s default ties with A's per-flow share
	// and must not draw the next flow away from the faster link.
	fast := upLink(linkA, 40)
	fast.RxBps, fast.ActiveBulk, fast.SRTT = 38*mbit, 1, 80*time.Millisecond
	unmeasured := upLink(linkB, 0)
	b, _ := newBalancer(t, model.ModeMax, unmeasured, fast)
	if d := b.Choose(bulkReq("dl.example")); d.Link != linkA {
		t.Errorf("40 Mbit/s with one download vs an unmeasured link: got %+v, want %q", d, linkA)
	}
}

func TestEqualCapacitiesStillSplit(t *testing.T) {
	b, clk := newBalancer(t, model.ModeMax, upLink(linkA, 50), upLink(linkB, 50))
	counts := burst(b, clk, 20, 3*time.Millisecond)
	if counts[linkA] != 10 || counts[linkB] != 10 {
		t.Errorf("equal links split %v, want 10/10", counts)
	}

	b, clk = newBalancer(t, model.ModeMax, upLink(linkA, 51), upLink(linkB, 50))
	counts = burst(b, clk, 20, 3*time.Millisecond)
	if counts[linkA] < 9 || counts[linkA] > 11 {
		t.Errorf("51 vs 50 Mbit/s split %v, want about 10/10", counts)
	}

	// Steady state: two equal links, one already busier, the idle one gets the flow.
	busy := upLink(linkA, 50)
	busy.RxBps, busy.ActiveBulk = 40*mbit, 2
	idle := upLink(linkB, 50)
	idle.RxBps, idle.ActiveBulk = 10*mbit, 1
	b, _ = newBalancer(t, model.ModeMax, busy, idle)
	if d := b.Choose(bulkReq("example.com")); d.Link != linkB {
		t.Errorf("equal links, A busier: got %+v, want %q", d, linkB)
	}
}

func TestTxSaturatedLinkExcluded(t *testing.T) {
	sat := upLink(linkA, 100)
	sat.CapTxBps, sat.TxBps = 10*mbit, 9.5*mbit
	b, _ := newBalancer(t, model.ModeMax, sat, upLink(linkB, 20))
	d := b.Choose(bulkReq("example.com"))
	if d.Link != linkB {
		t.Fatalf("tx-saturated A: got %+v, want %q", d, linkB)
	}
	if !slices.Equal(d.Fallbacks, []model.LinkID{linkA}) {
		t.Errorf("fallbacks = %v, want the saturated link last [%s]", d.Fallbacks, linkA)
	}

	// Exactly 0.9 cap_tx is not above the limit.
	edge := upLink(linkA, 100)
	edge.CapTxBps, edge.TxBps = 10*mbit, 9*mbit
	b, _ = newBalancer(t, model.ModeMax, edge, upLink(linkB, 20))
	if d := b.Choose(bulkReq("example.com")); d.Link != linkA {
		t.Errorf("tx at 0.9 cap: got %+v, want %q", d, linkA)
	}

	satB := upLink(linkB, 20)
	satB.CapTxBps, satB.TxBps = 10*mbit, 9.5*mbit
	b, _ = newBalancer(t, model.ModeMax, sat, satB)
	if d := b.Choose(bulkReq("example.com")); d.Link != linkA {
		t.Errorf("both tx-saturated: got %+v, want %q by capacity", d, linkA)
	}
}

func TestPendingExpiresAfter3s(t *testing.T) {
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 60))
	if d := b.Choose(bulkReq("a.example")); d.Link != linkA {
		t.Fatalf("first: %q, want %q", d.Link, linkA)
	}
	if d := b.Choose(bulkReq("b.example")); d.Link != linkB {
		t.Fatalf("second right away: %q, want %q (A has a pending flow)", d.Link, linkB)
	}

	b, clk := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 60))
	b.Choose(bulkReq("a.example"))
	clk.Advance(3100 * time.Millisecond)
	if d := b.Choose(bulkReq("b.example")); d.Link != linkA {
		t.Errorf("after 3 s: %q, want %q (pending expired)", d.Link, linkA)
	}
}

func TestSensitiveFlowsShrinkSCapacityForBulk(t *testing.T) {
	s := upLink(linkA, 100)
	s.SRTT = 10 * time.Millisecond
	other := upLink(linkB, 85)
	other.SRTT = 40 * time.Millisecond

	b, _ := newBalancer(t, model.ModeMax, s, other)
	if got := b.Sensitive(); got != linkA {
		t.Fatalf("S = %q, want %q", got, linkA)
	}
	if d := b.Choose(bulkReq("example.com")); d.Link != linkA {
		t.Errorf("S without sensitive flows: got %q, want %q", d.Link, linkA)
	}

	s.SensitiveFlows = 1
	b, _ = newBalancer(t, model.ModeMax, s, other)
	if d := b.Choose(bulkReq("example.com")); d.Link != linkB {
		t.Errorf("S with sensitive flows (0.8 cap): got %q, want %q", d.Link, linkB)
	}
}

func TestExploreStarvedUnconfirmedLink(t *testing.T) {
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 5))
	for i := 0; i < 5; i++ {
		if d := b.Choose(bulkReq(fmt.Sprintf("k%d.example", i))); d.Link != linkA || d.Reason != "bulk" {
			t.Fatalf("choice %d: got %+v, want %q by bulk", i, d, linkA)
		}
	}
	d := b.Choose(bulkReq("k5.example"))
	if d.Link != linkB || d.Reason != "explore" {
		t.Fatalf("6th choice: got %+v, want %q by explore", d, linkB)
	}
	if d := b.Choose(bulkReq("k6.example")); d.Link != linkA || d.Reason != "bulk" {
		t.Errorf("7th choice: got %+v, want %q by bulk", d, linkA)
	}
}

func TestExplorationNeverOverridesBinding(t *testing.T) {
	b, _ := newBalancer(t, model.ModeStable, upLink(linkA, 100), upLink(linkB, 5))
	b.Confirm("bound.example", "www.bound.example", linkA, confirmDst, 0)
	for i := 0; i < 5; i++ {
		b.Choose(bulkReq(fmt.Sprintf("k%d.example", i))) // B misses 5 free choices
	}
	// B is due for exploration, but a bound key keeps its link.
	d := b.Choose(hostReq("bound.example", "www.bound.example"))
	if d.Link != linkA || d.Reason != "binding" || !d.Pinned {
		t.Fatalf("bound key: got %+v, want binding to %q", d, linkA)
	}
	// The next free choice is the exploration.
	if d := b.Choose(bulkReq("k5.example")); d.Link != linkB || d.Reason != "explore" {
		t.Errorf("next free choice: got %+v, want %q by explore", d, linkB)
	}
}

func TestExploreLongestWaitingFirst(t *testing.T) {
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 5), upLink(linkC, 5))
	name := map[model.LinkID]string{linkA: "A", linkB: "B", linkC: "C"}
	var got []string
	for i := 0; i < 8; i++ {
		d := b.Choose(bulkReq(fmt.Sprintf("k%d.example", i)))
		got = append(got, name[d.Link]+":"+d.Reason)
	}
	want := []string{"A:bulk", "A:bulk", "A:bulk", "A:bulk", "A:bulk", "B:explore", "C:explore", "A:bulk"}
	if !slices.Equal(got, want) {
		t.Errorf("sequence %v, want %v", got, want)
	}
}

func TestExploreSkipsConfirmedLink(t *testing.T) {
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 5))
	loaded := upLink(linkB, 5)
	loaded.RxBps = 4.6 * mbit           // >= 0.9 cap
	loaded.SRTT = 80 * time.Millisecond // queue: srtt > min_rtt + 30 ms
	b.Update([]LinkView{upLink(linkA, 100), loaded})
	b.Update([]LinkView{upLink(linkA, 100), upLink(linkB, 5)}) // confirmation is remembered
	for i := 0; i < 8; i++ {
		if d := b.Choose(bulkReq(fmt.Sprintf("k%d.example", i))); d.Link != linkA {
			t.Fatalf("choice %d: got %+v, want %q (B capacity confirmed)", i, d, linkA)
		}
	}
}

// TestExploreSkipsSWhileItCarriesCalls: exploration measures a link by giving
// it a download; on S that download would take the line the calls need, so S
// is not explored while it carries sensitive flows.
func TestExploreSkipsSWhileItCarriesCalls(t *testing.T) {
	calls := upLink(linkB, 5)
	calls.SensitiveFlows = 1
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), calls)
	b.SetSensitivePin(linkB)
	for i := 0; i < 12; i++ {
		if d := b.Choose(bulkReq(fmt.Sprintf("k%d.example", i))); d.Link != linkA || d.Reason != "bulk" {
			t.Fatalf("choice %d: got %+v, want %q by bulk while S carries calls", i, d, linkA)
		}
	}
	// The calls ended: S is explored like any other unconfirmed link.
	b.Update([]LinkView{upLink(linkA, 100), upLink(linkB, 5)})
	if d := b.Choose(bulkReq("k12.example")); d.Link != linkB || d.Reason != "explore" {
		t.Errorf("S without calls: got %+v, want %q by explore", d, linkB)
	}
}

func TestExploreSkipsBloatedSuspectAndRefoundLinks(t *testing.T) {
	bloated := upLink(linkB, 5)
	bloated.SRTT = 80 * time.Millisecond
	suspect := upLink(linkB, 5)
	suspect.Suspect = true
	for name, v := range map[string]LinkView{"bloated": bloated, "suspect": suspect} {
		b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), v)
		for i := 0; i < 8; i++ {
			if d := b.Choose(bulkReq(fmt.Sprintf("k%d.example", i))); d.Link != linkA {
				t.Errorf("%s: choice %d got %+v, want %q", name, i, d, linkA)
				break
			}
		}
	}

	// Limited links are never explored, even when no link is Up.
	b, _ := newBalancer(t, model.ModeMax,
		withState(upLink(linkA, 100), model.StateLimited),
		withState(upLink(linkB, 5), model.StateLimited))
	for i := 0; i < 8; i++ {
		if d := b.Choose(bulkReq(fmt.Sprintf("k%d.example", i))); d.Link != linkA || d.Reason != "bulk" {
			t.Fatalf("limited: choice %d got %+v, want %q by bulk", i, d, linkA)
		}
	}

	// A link that comes back Up starts a new wait.
	b, _ = newBalancer(t, model.ModeMax, upLink(linkA, 100), upLink(linkB, 5))
	for i := 0; i < 5; i++ {
		b.Choose(bulkReq(fmt.Sprintf("k%d.example", i)))
	}
	b.Update([]LinkView{upLink(linkA, 100), withState(upLink(linkB, 5), model.StateDown)})
	b.Update([]LinkView{upLink(linkA, 100), upLink(linkB, 5)})
	if d := b.Choose(bulkReq("k5.example")); d.Link != linkA {
		t.Errorf("after B returned: got %+v, want %q (B waits 5 choices again)", d, linkA)
	}
}

// TestMeasuredLinkIsNotExplored: a capacity from a speed measurement counts as
// confirmed, so the slower measured link does not get every sixth download.
func TestMeasuredLinkIsNotExplored(t *testing.T) {
	fast, slow := upLink(linkA, 40), upLink(linkB, 5)
	slow.Measured = true
	b, _ := newBalancer(t, model.ModeMax, fast, slow)
	for i := 0; i < 8; i++ {
		if d := b.Choose(bulkReq(fmt.Sprintf("m%d.example", i))); d.Link != linkA {
			t.Fatalf("choice %d: got %+v, want %q (B measured, not explored)", i, d, linkA)
		}
	}
}

// TestSaturatedLinkOffersOnlyAFairShare: a full LTE phone whose estimate is
// its recent peak (18 Mbit/s) delivers 12 Mbit/s to 7 downloads right now.
// cap - rx = 6 looks like more than the idle 5 Mbit/s cable offers, but the
// phone queues: a new flow there only takes a share from the others. The
// idle cable must get it. Without the saturation the gap is real headroom.
func TestSaturatedLinkOffersOnlyAFairShare(t *testing.T) {
	phone := upLink(linkA, 18)
	phone.RxBps, phone.ActiveBulk = 12*mbit, 7
	phone.SRTT, phone.MinRTT = 300*time.Millisecond, 40*time.Millisecond
	cable := upLink(linkB, 5)

	full := phone
	full.RxSaturated = true
	b, _ := newBalancer(t, model.ModeMax, full, cable)
	if d := b.Choose(bulkReq("example.com")); d.Link != linkB {
		t.Errorf("saturated phone: got %+v, want the idle cable %q (E 2.25 vs 5)", d, linkB)
	}

	b, _ = newBalancer(t, model.ModeMax, phone, cable)
	if d := b.Choose(bulkReq("example.com")); d.Link != linkA {
		t.Errorf("phone with room: got %+v, want the phone %q (E 6 vs 5)", d, linkA)
	}
}
