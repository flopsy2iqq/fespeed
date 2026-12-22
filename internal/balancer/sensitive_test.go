package balancer

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

func ms(n float64) time.Duration { return time.Duration(n * float64(time.Millisecond)) }

// rttLink is an Up link whose sensitive score is srtt (no jitter, no loss).
func rttLink(id model.LinkID, srtt time.Duration) LinkView {
	v := upLink(id, 50)
	v.SRTT, v.Jitter, v.MinRTT = srtt, 0, srtt
	return v
}

// tick advances the clock by one second and feeds the views.
func tick(b *Balancer, clk *fakeClock, views ...LinkView) {
	clk.Advance(time.Second)
	b.Update(views)
}

func TestSensitiveInitialBest(t *testing.T) {
	b, _ := newBalancer(t, model.ModeStable, rttLink(linkA, ms(40)), rttLink(linkB, ms(20)))
	if s := b.Sensitive(); s != linkB {
		t.Errorf("S = %q, want the lower score %q", s, linkB)
	}
	b, _ = newBalancer(t, model.ModeStable, rttLink(linkB, ms(20)), rttLink(linkA, ms(20)))
	if s := b.Sensitive(); s != linkB {
		t.Errorf("S = %q on a tie, want the lower index %q", s, linkB)
	}
}

func TestSensitiveScoreIncludesJitterAndLoss(t *testing.T) {
	jittery := rttLink(linkA, ms(20))
	jittery.Jitter = ms(10) // 20 + 2*10 = 40
	b, _ := newBalancer(t, model.ModeStable, jittery, rttLink(linkB, ms(30)))
	if s := b.Sensitive(); s != linkB {
		t.Errorf("jitter: S = %q, want %q", s, linkB)
	}

	lossy := rttLink(linkA, ms(20))
	lossy.LossPct = 2 // 20 + 2*20 = 60
	b, _ = newBalancer(t, model.ModeStable, lossy, rttLink(linkB, ms(50)))
	if s := b.Sensitive(); s != linkB {
		t.Errorf("loss: S = %q, want %q", s, linkB)
	}
}

func TestSensitiveDoesNotFlipOnNoise(t *testing.T) {
	b, clk := newBalancer(t, model.ModeStable, rttLink(linkA, ms(14)), rttLink(linkB, ms(15)))
	if s := b.Sensitive(); s != linkA {
		t.Fatalf("S = %q, want %q", s, linkA)
	}
	noiseA := []float64{14, 16, 13, 15, 16, 14, 13}
	noiseB := []float64{15, 12, 14, 13, 16, 12, 15, 14, 13}
	for i := 0; i < 300; i++ {
		tick(b, clk, rttLink(linkA, ms(noiseA[i%len(noiseA)])), rttLink(linkB, ms(noiseB[i%len(noiseB)])))
		if s := b.Sensitive(); s != linkA {
			t.Fatalf("second %d: S flipped to %q on 14 vs 15 ms noise", i, s)
		}
	}
}

func TestSensitiveIgnoresShortSpikes(t *testing.T) {
	// S at about 14 ms against 15 ms; every 40 s S spikes to 45 ms for 5 s.
	// The gap then exceeds the margin, but never for 30 s in a row.
	b, clk := newBalancer(t, model.ModeStable, rttLink(linkA, ms(14)), rttLink(linkB, ms(15)))
	for i := 0; i < 300; i++ {
		a := ms(14)
		if i%40 >= 35 {
			a = ms(45)
		}
		tick(b, clk, rttLink(linkA, a), rttLink(linkB, ms(15)))
		if s := b.Sensitive(); s != linkA {
			t.Fatalf("second %d: S flipped to %q on a short spike", i, s)
		}
	}
}

func TestSensitiveMarginFloorIs15ms(t *testing.T) {
	// S at 40 ms: 25 % is 10 ms, so the 15 ms floor applies.
	b, clk := newBalancer(t, model.ModeStable, rttLink(linkA, ms(40)), rttLink(linkB, ms(60)))
	for _, other := range []float64{28, 25} { // gaps of 12 ms and exactly 15 ms
		for i := 0; i < 60; i++ {
			tick(b, clk, rttLink(linkA, ms(40)), rttLink(linkB, ms(other)))
		}
		if s := b.Sensitive(); s != linkA {
			t.Fatalf("S flipped on a %v ms gap, want more than 15 ms", 40-other)
		}
	}
	// A gap just above 15 ms flips S after 30 s.
	better := rttLink(linkB, ms(24.9))
	tick(b, clk, rttLink(linkA, ms(40)), better) // the gap starts here
	for i := 1; i < 30; i++ {
		tick(b, clk, rttLink(linkA, ms(40)), better)
		if s := b.Sensitive(); s != linkA {
			t.Fatalf("S flipped %d s into a 15.1 ms gap, want 30 s", i)
		}
	}
	tick(b, clk, rttLink(linkA, ms(40)), better)
	if s := b.Sensitive(); s != linkB {
		t.Errorf("S = %q after 30 s of a 15.1 ms gap, want %q", s, linkB)
	}
}

func TestSensitiveFlipsAfter30sOfGap(t *testing.T) {
	b, clk := newBalancer(t, model.ModeStable, rttLink(linkA, ms(20)), rttLink(linkB, ms(50)))
	if s := b.Sensitive(); s != linkA {
		t.Fatalf("S = %q, want %q", s, linkA)
	}
	worse, better := rttLink(linkA, ms(50)), rttLink(linkB, ms(20)) // gap 30 ms > max(15, 12.5)
	b.Update([]LinkView{worse, better})                             // gap starts at t0
	for i := 1; i < 30; i++ {
		tick(b, clk, worse, better)
		if s := b.Sensitive(); s != linkA {
			t.Fatalf("S flipped after %d s, want at least 30 s", i)
		}
	}
	tick(b, clk, worse, better)
	if s := b.Sensitive(); s != linkB {
		t.Errorf("S = %q after 30 s of a 30 ms gap, want %q", s, linkB)
	}
}

func TestSensitiveGapMustBeContinuous(t *testing.T) {
	b, clk := newBalancer(t, model.ModeStable, rttLink(linkA, ms(20)), rttLink(linkB, ms(50)))
	worse, better := rttLink(linkA, ms(50)), rttLink(linkB, ms(20))
	b.Update([]LinkView{worse, better})
	for i := 1; i < 20; i++ {
		tick(b, clk, worse, better)
	}
	tick(b, clk, worse, rttLink(linkB, ms(40))) // gap only 10 ms: the timer restarts
	for i := 1; i <= 29; i++ {
		tick(b, clk, worse, better)
		if s := b.Sensitive(); s != linkA {
			t.Fatalf("S flipped %d s after the gap restarted", i)
		}
	}
	tick(b, clk, worse, better)
	tick(b, clk, worse, better)
	if s := b.Sensitive(); s != linkB {
		t.Errorf("S = %q after 30 s of a continuous gap, want %q", s, linkB)
	}
}

func TestSensitiveRelativeMargin(t *testing.T) {
	// S at 100 ms: the margin is 25 ms, so 80 ms is not enough.
	b, clk := newBalancer(t, model.ModeStable, rttLink(linkA, ms(100)), rttLink(linkB, ms(130)))
	for i := 0; i < 60; i++ {
		tick(b, clk, rttLink(linkA, ms(100)), rttLink(linkB, ms(80)))
	}
	if s := b.Sensitive(); s != linkA {
		t.Fatalf("S flipped on a 20 ms gap at 100 ms, want %q", linkA)
	}
	for i := 0; i < 31; i++ {
		tick(b, clk, rttLink(linkA, ms(100)), rttLink(linkB, ms(70)))
	}
	if s := b.Sensitive(); s != linkB {
		t.Errorf("S = %q after 30 s of a 30 ms gap at 100 ms, want %q", s, linkB)
	}
}

func TestSensitiveOneBadRoundDoesNotMoveS(t *testing.T) {
	good, other := rttLink(linkA, ms(20)), rttLink(linkB, ms(30))
	b, clk := newBalancer(t, model.ModeStable, good, other)
	spike := good
	spike.SRTT, spike.LossPct = ms(200), 1.6
	tick(b, clk, spike, other)
	for i := 0; i < 60; i++ {
		tick(b, clk, good, other)
		if s := b.Sensitive(); s != linkA {
			t.Fatalf("S moved after one bad round: %q", s)
		}
	}
}

func TestSensitiveReplacedAtOnceWhenSLeavesUp(t *testing.T) {
	for _, st := range []model.LinkState{model.StateDown, model.StateLimited, model.StateProbing} {
		b, _ := newBalancer(t, model.ModeStable, rttLink(linkA, ms(20)), rttLink(linkB, ms(60)), rttLink(linkC, ms(40)))
		b.Update([]LinkView{withState(rttLink(linkA, ms(20)), st), rttLink(linkB, ms(60)), rttLink(linkC, ms(40))})
		if s := b.Sensitive(); s != linkC {
			t.Errorf("S %v: S = %q, want the best Up link %q at once", st, s, linkC)
		}
	}
	b, _ := newBalancer(t, model.ModeStable, rttLink(linkA, ms(20)), rttLink(linkB, ms(60)))
	b.Update([]LinkView{rttLink(linkB, ms(60))})
	if s := b.Sensitive(); s != linkB {
		t.Errorf("S removed: S = %q, want %q", s, linkB)
	}

	// A suspect S is still a candidate and stays S.
	sus := rttLink(linkA, ms(20))
	sus.Suspect = true
	b, _ = newBalancer(t, model.ModeStable, rttLink(linkA, ms(20)), rttLink(linkB, ms(60)))
	b.Update([]LinkView{sus, rttLink(linkB, ms(60))})
	if s := b.Sensitive(); s != linkA {
		t.Errorf("suspect S: S = %q, want %q", s, linkA)
	}
}

func TestSensitiveChoiceBindsKeyToS(t *testing.T) {
	fast := upLink(linkA, 100)
	fast.SRTT = ms(60)
	s := upLink(linkB, 20)
	s.SRTT = ms(10)
	b, _ := newBalancer(t, model.ModeStable, fast, s, withState(upLink(linkC, 50), model.StateUp))
	d := b.Choose(classReq(model.ClassSensitive, "game.example"))
	if d.Link != linkB || d.Reason != "sensitive" || !d.Pinned || d.HedgeAfter != 0 {
		t.Fatalf("sensitive: got %+v, want pinned S %q without hedge", d, linkB)
	}
	// Fallbacks by score: C (30+4) before A (60+4).
	if !slices.Equal(d.Fallbacks, []model.LinkID{linkC, linkA}) {
		t.Errorf("fallbacks = %v, want [%s %s]", d.Fallbacks, linkC, linkA)
	}
	// The game's TCP login to the same key follows S in Stable mode.
	if d := b.Choose(hostReq("game.example", "login.game.example")); d.Link != linkB || d.Reason != "binding" {
		t.Errorf("bulk flow to the sensitive key: got %+v, want binding to %q", d, linkB)
	}
	// The sensitive binding overrides an older one.
	b.Confirm("other.example", "www.other.example", linkA, confirmDst, 0)
	b.Choose(classReq(model.ClassSensitive, "other.example"))
	if d := b.Choose(hostReq("other.example", "www.other.example")); d.Link != linkB || d.Reason != "binding" {
		t.Errorf("sensitive flow did not move the binding to S: %+v", d)
	}
}

func TestSensitiveAmongLimitedOnly(t *testing.T) {
	b, _ := newBalancer(t, model.ModeStable,
		withState(rttLink(linkA, ms(80)), model.StateLimited),
		withState(rttLink(linkB, ms(30)), model.StateLimited))
	if s := b.Sensitive(); s != linkB {
		t.Fatalf("S = %q among Limited links, want %q", s, linkB)
	}
	b.Choose(classReq(model.ClassSensitive, "game.example"))
	b.Update([]LinkView{withState(rttLink(linkA, ms(80)), model.StateUp), withState(rttLink(linkB, ms(30)), model.StateLimited)})
	if s := b.Sensitive(); s != linkA {
		t.Errorf("S = %q after an Up link appeared, want %q", s, linkA)
	}
	if d := b.Choose(hostReq("game.example", "login.game.example")); d.Reason == "binding" {
		t.Errorf("a binding to a Limited S was made: %+v", d)
	}
}

func TestSensitiveScoreIncludesFlaps(t *testing.T) {
	flappy := rttLink(linkA, ms(20))
	flappy.Flaps1h = 1 // 20 + 100 = 120
	b, _ := newBalancer(t, model.ModeStable, flappy, rttLink(linkB, ms(110)))
	if s := b.Sensitive(); s != linkB {
		t.Errorf("one flap: S = %q, want %q", s, linkB)
	}
	b, _ = newBalancer(t, model.ModeStable, flappy, rttLink(linkB, ms(130)))
	if s := b.Sensitive(); s != linkA {
		t.Errorf("one flap against 130 ms: S = %q, want %q", s, linkA)
	}
}

func TestSensitiveLeavesFlappingLinkAfter30s(t *testing.T) {
	b, clk := newBalancer(t, model.ModeStable, rttLink(linkA, ms(20)), rttLink(linkB, ms(40)))
	if s := b.Sensitive(); s != linkA {
		t.Fatalf("S = %q, want %q", s, linkA)
	}
	flapping := rttLink(linkA, ms(20))
	flapping.Flaps1h = 2 // 220 ms against 40 ms

	b.Update([]LinkView{flapping, rttLink(linkB, ms(40))}) // the gap starts at t0
	for i := 1; i < 30; i++ {
		tick(b, clk, flapping, rttLink(linkB, ms(40)))
		if s := b.Sensitive(); s != linkA {
			t.Fatalf("S left the flapping link after %d s, want 30 s of hysteresis", i)
		}
	}
	tick(b, clk, flapping, rttLink(linkB, ms(40)))
	if s := b.Sensitive(); s != linkB {
		t.Errorf("S = %q after 30 s of flaps, want the stable %q", s, linkB)
	}
}

func TestSensitivePinOverridesScoreAtOnce(t *testing.T) {
	fast, stable := rttLink(linkA, ms(20)), rttLink(linkB, ms(60))
	b, clk := newBalancer(t, model.ModeStable, fast, stable)
	if s := b.Sensitive(); s != linkA {
		t.Fatalf("S = %q, want %q", s, linkA)
	}
	b.SetSensitivePin(linkB)
	if s := b.Sensitive(); s != linkB {
		t.Fatalf("S = %q right after the pin, want %q", s, linkB)
	}
	for i := 0; i < 120; i++ {
		tick(b, clk, fast, stable)
		if s := b.Sensitive(); s != linkB {
			t.Fatalf("second %d: S = %q, want the pinned %q", i, s, linkB)
		}
	}
	d := b.Choose(classReq(model.ClassSensitive, "game.example"))
	if d.Link != linkB || d.Reason != "sensitive" || !d.Pinned || d.HedgeAfter != 0 {
		t.Errorf("sensitive flow: got %+v, want pinned %q without hedge", d, linkB)
	}
	if !slices.Equal(d.Fallbacks, []model.LinkID{linkA}) {
		t.Errorf("fallbacks = %v, want [%s]", d.Fallbacks, linkA)
	}
}

func TestSensitivePinFallsBackAndIsTakenBackAtOnce(t *testing.T) {
	fast, stable := rttLink(linkA, ms(20)), rttLink(linkB, ms(60))
	for _, st := range []model.LinkState{model.StateDown, model.StateProbing, model.StateLimited} {
		b, clk := newBalancer(t, model.ModeStable, fast, stable)
		b.SetSensitivePin(linkB)
		tick(b, clk, fast, withState(stable, st))
		if s := b.Sensitive(); s != linkA {
			t.Errorf("pinned link %v: S = %q, want the automatic choice %q", st, s, linkA)
		}
		tick(b, clk, fast, stable)
		if s := b.Sensitive(); s != linkB {
			t.Errorf("pinned link back Up after %v: S = %q, want %q at once", st, s, linkB)
		}
	}

	// With no link Up a Limited pinned link is a candidate and keeps S.
	b, _ := newBalancer(t, model.ModeStable, withState(fast, model.StateLimited), withState(stable, model.StateLimited))
	if s := b.Sensitive(); s != linkA {
		t.Fatalf("Limited only, no pin: S = %q, want %q", s, linkA)
	}
	b.SetSensitivePin(linkB)
	if s := b.Sensitive(); s != linkB {
		t.Errorf("Limited only, pinned: S = %q, want %q", s, linkB)
	}
}

func TestSensitivePinToUnknownLinkWaitsForIt(t *testing.T) {
	fast, stable := rttLink(linkA, ms(20)), rttLink(linkB, ms(60))
	b, clk := newBalancer(t, model.ModeStable, fast)
	b.SetSensitivePin(linkB)
	if s := b.Sensitive(); s != linkA {
		t.Fatalf("pin to a missing link: S = %q, want %q", s, linkA)
	}
	tick(b, clk, fast, stable)
	if s := b.Sensitive(); s != linkB {
		t.Errorf("pinned link appeared: S = %q, want %q at once", s, linkB)
	}
}

func TestSensitiveUnpinReturnsToHysteresis(t *testing.T) {
	fast, stable := rttLink(linkA, ms(20)), rttLink(linkB, ms(60))
	b, clk := newBalancer(t, model.ModeStable, fast, stable)
	b.SetSensitivePin(linkB)
	for i := 0; i < 40; i++ {
		tick(b, clk, fast, stable)
	}
	b.SetSensitivePin("") // the 40 ms gap starts counting here
	if s := b.Sensitive(); s != linkB {
		t.Fatalf("S = %q right after the unpin, want %q until the hysteresis says otherwise", s, linkB)
	}
	for i := 1; i < 30; i++ {
		tick(b, clk, fast, stable)
		if s := b.Sensitive(); s != linkB {
			t.Fatalf("S moved %d s after the unpin, want 30 s", i)
		}
	}
	tick(b, clk, fast, stable)
	if s := b.Sensitive(); s != linkA {
		t.Errorf("S = %q 30 s after the unpin, want the better %q", s, linkA)
	}
}

func TestSensitivePinLeavesLocalAndBulkAlone(t *testing.T) {
	primary := upLink(linkA, 100)
	primary.Primary, primary.SRTT = true, ms(20)
	stable := upLink(linkB, 20)
	stable.SRTT = ms(60)
	b, _ := newBalancer(t, model.ModeMax, primary, stable)
	b.SetSensitivePin(linkB)
	if d := b.Choose(classReq(model.ClassLocal, "192.168.1.0/24")); d.Link != linkA || d.Reason != "local" {
		t.Errorf("local with S pinned elsewhere: got %+v, want primary %q", d, linkA)
	}
	if d := b.Choose(bulkReq("example.com")); d.Link != linkA || d.Reason != "bulk" {
		t.Errorf("bulk with S pinned elsewhere: got %+v, want %q by bulk", d, linkA)
	}
	if d := b.Choose(classReq(model.ClassDNS, "")); d.Link != linkB {
		t.Errorf("dns: got %+v, want the pinned S %q", d, linkB)
	}
}

// TestUserSetupPinnedEthernetWithFastPhone is the reported setup: Ethernet at
// about 5 Mbit/s is pinned for calls, a USB phone at about 40 Mbit/s should
// take the downloads.
func TestUserSetupPinnedEthernetWithFastPhone(t *testing.T) {
	ethernet := upLink(linkA, 5)
	ethernet.Primary, ethernet.SRTT, ethernet.Jitter, ethernet.MinRTT = true, ms(60), ms(5), ms(55) // score 70
	phone := upLink(linkB, 40)
	phone.SRTT, phone.Jitter, phone.MinRTT = ms(20), ms(2), ms(18) // score 24: automatic S would be the phone

	b, clk := newBalancer(t, model.ModeStable, ethernet, phone)
	if s := b.Sensitive(); s != linkB {
		t.Fatalf("no pin: S = %q, want the lower-score phone %q", s, linkB)
	}
	b.SetSensitivePin(linkA)

	// Ethernet's capacity is never confirmed (it only carries calls), and
	// S is not explored while it carries them.
	call := b.Choose(classReq(model.ClassSensitive, "discord.gg"))
	if call.Link != linkA || !call.Pinned || call.HedgeAfter != 0 {
		t.Fatalf("call: got %+v, want pinned Ethernet %q without hedge", call, linkA)
	}
	ethernet.SensitiveFlows = 1

	// One download saturates the phone; new bulk flows keep going to it.
	phone.RxBps, phone.ActiveBulk, phone.SRTT = 38*mbit, 1, ms(90)
	for i := 0; i < 60; i++ {
		tick(b, clk, ethernet, phone)
		if s := b.Sensitive(); s != linkA {
			t.Fatalf("second %d: S = %q, want the pinned Ethernet %q", i, s, linkA)
		}
		d := b.Choose(hostReq(fmt.Sprintf("dl%d.example", i), fmt.Sprintf("cdn.dl%d.example", i)))
		if d.Link != linkB {
			t.Fatalf("second %d: bulk flow got %+v, want the phone %q", i, d, linkB)
		}
	}
	if d := b.Choose(classReq(model.ClassSensitive, "telegram.org")); d.Link != linkA {
		t.Errorf("second call: got %+v, want Ethernet %q", d, linkA)
	}
}
