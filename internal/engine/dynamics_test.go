package engine

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/balancer"
	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/stats"
)

// The tests in this file drive the whole capacity loop of the engine with a
// fluid model of the traffic: every simulated second each source delivers its
// real capacity, shared max-min fairly by the flows that want more, its
// probes queue while it is full, the engine ticks, and a download client
// keeps a fixed number of connections open, placing every new one with the
// balancer. They check that the estimate follows the real capacity and that
// neither source sits idle while the other is full.

// simLink is the real behaviour of one source.
type simLink struct {
	id    model.LinkID
	base  time.Duration         // probe RTT while the source is not full
	bloat time.Duration         // added to it while the source is full
	cap   func(sec int) float64 // real receive capacity, bits/s
}

// simFlow is one download connection.
type simFlow struct {
	f      *stats.Flow
	link   model.LinkID
	left   float64               // bytes left to download
	demand func(sec int) float64 // most it wants this second, bits/s; nil = no limit
}

// simSecond is what one simulated second delivered.
type simSecond struct {
	rx    map[model.LinkID]float64 // bits/s
	capRx map[model.LinkID]float64 // the engine's estimate after the tick
	flows map[model.LinkID]int     // connections open during the second
}

type sim struct {
	t      *testing.T
	te     *testEngine
	links  []*simLink
	flows  []*simFlow
	sec    int
	opened int
	hist   []simSecond

	mu      sync.Mutex
	realCap map[model.LinkID]float64 // read by the fake speed measurement
}

// newSim starts the engine with the given sources, the first one primary.
// Every speed measurement returns the source's real capacity at that time.
func newSim(t *testing.T, links ...*simLink) *sim {
	t.Helper()
	infos := map[model.LinkID]model.LinkInfo{guidEth: ethInfo(), guidPhone: phoneInfo()}
	var li []model.LinkInfo
	var srcs []model.SourceConfig
	for i, l := range links {
		li = append(li, infos[l.id])
		srcs = append(srcs, src(l.id, i == 0))
	}
	s := &sim{t: t, links: links, realCap: make(map[model.LinkID]float64)}
	s.setCaps()
	f := newFakeOS(li...)
	f.setMeasure(func(_ context.Context, l dialer.Link) (float64, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.realCap[l.ID], nil
	})
	s.te = newTest(t, f, Options{
		ConfigPath: writeConfig(t, srcs...),
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	s.te.start(t)
	s.pumpMeasures()
	// Idle probe rounds first, so the 5-minute minimum is the idle RTT.
	for range 3 {
		for _, l := range links {
			s.te.roundRTT(t, l.id, model.RoundBoth, l.base)
		}
		s.te.clk.Add(time.Second)
		s.te.tick()
	}
	return s
}

func (s *sim) setCaps() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.links {
		s.realCap[l.id] = l.cap(s.sec)
	}
}

func (s *sim) pumpMeasures() {
	s.t.Helper()
	var ids []model.LinkID
	for _, l := range s.links {
		ids = append(ids, l.id)
	}
	s.te.pumpMeasured(s.t, ids...)
}

// steamRequest is a download connection to a CDN host (never bound).
func steamRequest() balancer.Request {
	return balancer.Request{
		Proto: model.ProtoTCP,
		Src:   netip.MustParseAddrPort("172.19.0.1:50001"),
		Dst:   netip.MustParseAddrPort("203.0.113.20:80"),
		Class: model.ClassBulk,
		Host:  "cache4-fra1.steamcontent.com",
		Key:   "steamcontent.com",
	}
}

// chunkSizes are the sizes of successive download chunks, in turn, so the
// connections do not all end in the same second.
var chunkSizes = []float64{1.5e6, 2.5e6, 1e6, 3e6, 2e6, 1.75e6, 2.25e6}

// keep opens connections until conns are open, placing each with the
// balancer like the relay does.
func (s *sim) keep(conns int, demand func(int) float64) {
	s.t.Helper()
	for len(s.flows) < conns {
		r := steamRequest()
		d := s.te.bal.Choose(r)
		if d.Link == "" {
			s.t.Fatalf("second %d: no source for a download", s.sec)
		}
		s.te.bal.Confirm(r.Key, r.Host, d.Link, r.Dst.Addr(), 50*time.Millisecond)
		s.flows = append(s.flows, &simFlow{
			f:      s.te.stats.StartFlow(flowMeta(d.Link, model.ClassBulk)),
			link:   d.Link,
			left:   chunkSizes[s.opened%len(chunkSizes)],
			demand: demand,
		})
		s.opened++
	}
}

// step runs one second: delivery, probe rounds, the engine tick.
func (s *sim) step() {
	s.t.Helper()
	s.setCaps()
	sec := simSecond{rx: map[model.LinkID]float64{}, capRx: map[model.LinkID]float64{}, flows: map[model.LinkID]int{}}
	for _, l := range s.links {
		var on []*simFlow
		var want []float64
		for _, fl := range s.flows {
			if fl.link != l.id {
				continue
			}
			sec.flows[l.id]++
			d := math.Inf(1)
			if fl.demand != nil {
				d = fl.demand(s.sec)
			}
			if d = min(d, fl.left*8); d > 0 {
				on, want = append(on, fl), append(want, d)
			}
		}
		got, full := waterFill(l.cap(s.sec), want)
		var total float64
		for i, fl := range on {
			n := got[i] / 8
			fl.f.AddRx(int(n))
			fl.left -= n
			total += got[i]
		}
		sec.rx[l.id] = total
		rtt := l.base
		if full {
			rtt += l.bloat
		}
		if rt := s.te.rts[l.id]; rt != nil && rt.sess != nil {
			s.te.roundRTT(s.t, l.id, model.RoundBoth, rtt)
		}
	}
	kept := s.flows[:0]
	for _, fl := range s.flows {
		if fl.left < 1 {
			fl.f.End()
			continue
		}
		kept = append(kept, fl)
	}
	s.flows = kept
	s.te.clk.Add(time.Second)
	s.te.tick()
	s.pumpMeasures()
	for _, l := range s.links {
		sec.capRx[l.id] = s.te.stats.Link(l.id).CapRx
	}
	s.hist = append(s.hist, sec)
	s.sec++
}

// waterFill shares capacity among demands max-min fairly. full reports that
// the demands exceed the capacity, so a queue builds.
func waterFill(capacity float64, want []float64) (got []float64, full bool) {
	got = make([]float64, len(want))
	var sum float64
	for _, w := range want {
		sum += w
	}
	if sum <= capacity {
		copy(got, want)
		return got, false
	}
	left := capacity
	rest := make([]int, len(want))
	for i := range rest {
		rest[i] = i
	}
	for len(rest) > 0 {
		fair := left / float64(len(rest))
		var next []int
		for _, i := range rest {
			if want[i] <= fair {
				got[i] = want[i]
				left -= want[i]
			} else {
				next = append(next, i)
			}
		}
		if len(next) == len(rest) {
			for _, i := range next {
				got[i] = fair
			}
			break
		}
		rest = next
	}
	return got, true
}

// avgRx is the mean delivered rate of id over seconds [from, to).
func (s *sim) avgRx(id model.LinkID, from, to int) float64 {
	var sum float64
	for _, h := range s.hist[from:to] {
		sum += h.rx[id]
	}
	return sum / float64(to-from)
}

// idleSeconds counts the seconds in [from, to) without a connection on id.
func (s *sim) idleSeconds(id model.LinkID, from, to int) int {
	n := 0
	for _, h := range s.hist[from:to] {
		if h.flows[id] == 0 {
			n++
		}
	}
	return n
}

// trace prints the history every step seconds for a failure message.
func (s *sim) trace(from, to, step int) string {
	var b strings.Builder
	for i := max(from, 0); i < to && i < len(s.hist); i += step {
		h := s.hist[i]
		fmt.Fprintf(&b, "\n  t=%3d", i)
		for _, l := range s.links {
			name := "cable"
			if l.id == guidPhone {
				name = "phone"
			}
			fmt.Fprintf(&b, "  %s real %4.1f rx %4.1f cap %4.1f conns %d", name, l.cap(i)/1e6, h.rx[l.id]/1e6, h.capRx[l.id]/1e6, h.flows[l.id])
		}
	}
	return b.String()
}

// phoneLink is LTE: a deep queue (300 ms) while full.
func phoneLink(capf func(int) float64) *simLink {
	return &simLink{id: guidPhone, base: 40 * time.Millisecond, bloat: 300 * time.Millisecond, cap: capf}
}

// cableLink is a wired line with a modest queue (40 ms) while full.
func cableLink(capf func(int) float64) *simLink {
	return &simLink{id: guidEth, base: 10 * time.Millisecond, bloat: 40 * time.Millisecond, cap: capf}
}

func constant(bps float64) func(int) float64 { return func(int) float64 { return bps } }

// TestDynamicsPhoneCapacityDrop: the phone, measured at 40 Mbit/s, really
// drops to 8 Mbit/s for four minutes under a download (8 connections). Its
// queue then shows at a fifth of its estimate, which the "loaded at half the
// estimate" rule never counted: the estimate only decayed 2 %/min, and every
// new connection went to the phone while the cable sat idle. The estimate
// must follow within half a minute and the cable must carry its 5 Mbit/s.
// When the phone recovers, its connections speed up and the estimate rises
// with them (scenario 5 without a re-measurement).
func TestDynamicsPhoneCapacityDrop(t *testing.T) {
	const dropAt, upAt = 60, 300
	phone := phoneLink(func(sec int) float64 {
		if sec >= dropAt && sec < upAt {
			return 8e6
		}
		return 40e6
	})
	s := newSim(t, cableLink(constant(5e6)), phone)
	for s.sec < upAt+60 {
		s.keep(8, nil)
		s.step()
	}
	if got := s.avgRx(guidPhone, 10, dropAt); got < 36e6 {
		t.Errorf("before the drop the phone carried %.1f Mbit/s, want about 40%s", got/1e6, s.trace(0, dropAt, 5))
	}
	if got := s.hist[dropAt+30].capRx[guidPhone]; got > 12e6 {
		t.Errorf("30 s after the drop the phone's estimate is %.1f Mbit/s, want about 8%s", got/1e6, s.trace(dropAt-5, dropAt+60, 2))
	}
	if got := s.avgRx(guidEth, dropAt+30, upAt); got < 4e6 {
		t.Errorf("while the phone gives 8 Mbit/s the cable carried %.1f Mbit/s, want it full (5)%s", got/1e6, s.trace(dropAt, upAt, 10))
	}
	if got := s.avgRx(guidPhone, dropAt+30, upAt); got < 7e6 {
		t.Errorf("while the phone gives 8 Mbit/s it carried %.1f Mbit/s, want it full%s", got/1e6, s.trace(dropAt, upAt, 10))
	}
	if got := s.avgRx(guidPhone, upAt+30, upAt+60); got < 30e6 {
		t.Errorf("after the phone recovered it carried %.1f Mbit/s, want about 40%s", got/1e6, s.trace(upAt-5, upAt+60, 2))
	}
}

// TestDynamicsBurstyDownloadKeepsThePhoneFirst: a download that runs in
// bursts (10 s at full speed, 5 s waiting for the disk) on a 40 Mbit/s phone
// next to a 5 Mbit/s cable. The phone's estimate must stay near its real
// capacity and the phone must carry most of the download.
func TestDynamicsBurstyDownloadKeepsThePhoneFirst(t *testing.T) {
	s := newSim(t, cableLink(constant(5e6)), phoneLink(constant(40e6)))
	bursty := func(sec int) float64 {
		if sec%15 < 10 {
			return math.Inf(1)
		}
		return 0
	}
	for s.sec < 300 {
		s.keep(8, bursty)
		s.step()
	}
	for i := 30; i < 300; i++ {
		if ph, eth := s.hist[i].capRx[guidPhone], s.hist[i].capRx[guidEth]; ph < 30e6 || ph <= eth {
			t.Fatalf("t=%d: phone estimate %.1f vs cable %.1f Mbit/s, want the phone near 40%s", i, ph/1e6, eth/1e6, s.trace(i-20, i+5, 1))
		}
	}
	if ph, eth := s.avgRx(guidPhone, 30, 300), s.avgRx(guidEth, 30, 300); ph < 4*eth {
		t.Errorf("phone carried %.1f, cable %.1f Mbit/s; want the phone to carry most%s", ph/1e6, eth/1e6, s.trace(0, 300, 5))
	}
}

// TestDynamicsSaturatedCableSendsNewFlowsToIdlePhone: the cable carries
// four long downloads at its 5 Mbit/s for 40 minutes while the phone
// (15 Mbit/s) is idle. Every new download goes to the phone, also after its
// estimate decayed for half an hour without traffic.
func TestDynamicsSaturatedCableSendsNewFlowsToIdlePhone(t *testing.T) {
	s := newSim(t, cableLink(constant(5e6)), phoneLink(constant(15e6)))
	for range 4 {
		fl := s.te.stats.StartFlow(flowMeta(guidEth, model.ClassBulk))
		s.flows = append(s.flows, &simFlow{f: fl, link: guidEth, left: math.Inf(1)})
	}
	for s.sec < 40*60 {
		s.step()
		if s.sec%60 != 0 {
			continue
		}
		if d := s.te.bal.Choose(steamRequest()); d.Link != guidPhone {
			t.Fatalf("t=%d s: a new download went to %s, want the idle phone (phone cap %.1f, cable cap %.1f)%s",
				s.sec, d.Link, s.te.stats.Link(guidPhone).CapRx/1e6, s.te.stats.Link(guidEth).CapRx/1e6, s.trace(s.sec-30, s.sec, 5))
		}
		s.te.clk.Add(4 * time.Second) // the pending entry of that choice expires
		s.te.tick()
	}
}

// TestDynamicsBothBusySplitByCapacity is the field report played for five
// minutes: Steam keeps 8 connections, the phone (LTE, 10 to 20 Mbit/s from
// second to second, 300 ms of queue when full) and the cable (5 Mbit/s).
// Both must stay close to full in every 20 s window, and the cable must not
// be left without a connection while the phone is full: an estimate at the
// phone's recent peak is not room while the phone queues.
func TestDynamicsBothBusySplitByCapacity(t *testing.T) {
	lte := func(sec int) float64 { // a fixed, uneven swing between 10 and 20 Mbit/s
		return 15e6 + 5e6*math.Sin(float64(sec)*0.7)*math.Cos(float64(sec)*0.13)
	}
	s := newSim(t, cableLink(constant(5e6)), phoneLink(lte))
	for s.sec < 300 {
		s.keep(8, nil)
		s.step()
	}
	if n := s.idleSeconds(guidEth, 10, 300); n > 0 {
		t.Errorf("the cable had no connection in %d seconds while the phone was full%s", n, s.trace(10, 300, 5))
	}
	for from := 20; from+20 <= 300; from += 20 {
		var real float64
		for i := from; i < from+20; i++ {
			real += lte(i)
		}
		real /= 20
		if ph := s.avgRx(guidPhone, from, from+20); ph < 0.8*real {
			t.Fatalf("t=%d..%d: phone carried %.1f of its %.1f Mbit/s%s", from, from+20, ph/1e6, real/1e6, s.trace(from-20, from+20, 1))
		}
		if eth := s.avgRx(guidEth, from, from+20); eth < 3.5e6 {
			t.Fatalf("t=%d..%d: cable carried %.1f of its 5 Mbit/s%s", from, from+20, eth/1e6, s.trace(from-20, from+20, 1))
		}
	}
}

// TestDynamicsPhoneRecoversAfterACollapse: the phone (40 Mbit/s) nearly
// stalls for a minute under a lasting queue, its estimate collapses and the
// downloads move to the cable. When its capacity comes back the phone must
// carry most of the download again within a minute.
func TestDynamicsPhoneRecoversAfterACollapse(t *testing.T) {
	const stallAt, backAt = 150, 210
	phone := phoneLink(func(sec int) float64 {
		if sec >= stallAt && sec < backAt {
			return 1.5e6
		}
		return 40e6
	})
	s := newSim(t, cableLink(constant(5e6)), phone)
	for s.sec < backAt+90 {
		s.keep(8, nil)
		s.step()
	}
	if got := s.hist[backAt-1].capRx[guidPhone]; got > 6e6 {
		t.Errorf("at the end of the stall the phone's estimate is %.1f Mbit/s, want it collapsed%s", got/1e6, s.trace(stallAt-5, backAt, 2))
	}
	if got := s.avgRx(guidEth, stallAt+30, backAt); got < 4e6 {
		t.Errorf("during the stall the cable carried %.1f Mbit/s, want it full%s", got/1e6, s.trace(stallAt-5, backAt, 2))
	}
	if got := s.avgRx(guidPhone, backAt+60, backAt+90); got < 30e6 {
		t.Errorf("a minute after the phone came back it carried %.1f Mbit/s, want about 40%s", got/1e6, s.trace(backAt-10, backAt+90, 2))
	}
}

// TestDynamicsIdlePhoneIsMeasuredAgainAfterACollapse: scenario 5 through the
// collapse re-measurement. A stall under a lasting queue collapses the
// phone's estimate; the downloads end and the idle phone is measured again
// while it still stalls, which confirms the collapse. That measurement must
// not become the new reference: once the phone is back at 40 Mbit/s it is
// measured again within minutes (not the 30 of the periodic rule), so the
// next download goes to it and not to the cable.
func TestDynamicsIdlePhoneIsMeasuredAgainAfterACollapse(t *testing.T) {
	const stallAt, backAt = 130, 150
	phone := phoneLink(func(sec int) float64 {
		if sec >= stallAt && sec < backAt {
			return 1.5e6
		}
		return 40e6
	})
	s := newSim(t, cableLink(constant(5e6)), phone)
	for s.sec < stallAt+15 {
		s.keep(4, nil)
		s.step()
	}
	if got := s.te.stats.Link(guidPhone).CapRx; got > 6e6 {
		t.Fatalf("setup: the phone's estimate is %.1f Mbit/s after the stall, want it collapsed%s", got/1e6, s.trace(stallAt-5, s.sec, 1))
	}
	for _, fl := range s.flows { // the download ends
		fl.f.End()
	}
	s.flows = nil
	for s.sec < backAt {
		s.step()
	}
	if got := s.te.stats.Link(guidPhone).CapRx; got > 2e6 {
		t.Fatalf("setup: estimate %.1f Mbit/s, want the stall measured at 1.5", got/1e6)
	}
	for s.sec < backAt+5*60 && s.te.stats.Link(guidPhone).CapRx < 35e6 {
		s.step()
	}
	if got := s.te.stats.Link(guidPhone).CapRx; got < 35e6 {
		t.Fatalf("an idle collapsed phone was not measured again within 5 minutes of its recovery: estimate %.1f Mbit/s, %d measurements",
			got/1e6, measureCount(s.te.os, guidPhone))
	}
	if d := s.te.bal.Choose(steamRequest()); d.Link != guidPhone {
		t.Fatalf("after the re-measurement the next download went to %s, want the phone", d.Link)
	}
}

// TestDynamicsLastingDropIsNotMeasuredEveryCollapseGap: the phone, measured
// at 40 Mbit/s, drops to 8 for good and stays idle. Every collapse
// measurement confirms the drop; the waits between them double, so 70 idle
// minutes cost a handful of measurements, not one every 2 minutes, and the
// estimate stays at the real 8 Mbit/s.
func TestDynamicsLastingDropIsNotMeasuredEveryCollapseGap(t *testing.T) {
	phone := phoneLink(func(sec int) float64 {
		if sec >= 10 {
			return 8e6
		}
		return 40e6
	})
	s := newSim(t, cableLink(constant(5e6)), phone)
	for s.sec < 60 {
		s.keep(4, nil)
		s.step()
	}
	for _, fl := range s.flows {
		fl.f.End()
	}
	s.flows = nil
	for s.sec < 70*60 {
		s.step()
	}
	// The first measurement, then about 2, 6, 14, 30 and 60 minutes in.
	if n := measureCount(s.te.os, guidPhone); n < 3 || n > 7 {
		t.Errorf("%d measurements of the phone in 70 minutes, want a backing-off handful", n)
	}
	if got := s.te.stats.Link(guidPhone).CapRx; got < 6e6 || got > 9e6 {
		t.Errorf("phone estimate %.1f Mbit/s, want about the real 8", got/1e6)
	}
}

// TestMeasurementQueueIsNotSaturation: a speed measurement fills the link
// and queues its probes, but its bytes never reach the registry. With a
// trickle download active (a bulk flow at 0.4 Mbit/s) that queue looked
// like a full receive direction at 0.4 Mbit/s, and the saturation right
// after the measurement threw its 40 Mbit/s away.
func TestMeasurementQueueIsNotSaturation(t *testing.T) {
	f := newFakeOS(ethInfo())
	free, release := release(t)
	f.setMeasure(func(ctx context.Context, _ dialer.Link) (float64, error) {
		select {
		case <-free:
			return 40e6, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	})
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	if !te.rts[guidEth].measuring {
		t.Fatal("setup: the first measurement is not running")
	}
	trickle := te.stats.StartFlow(flowMeta(guidEth, model.ClassBulk))
	defer trickle.End()
	for range 3 {
		te.roundRTT(t, guidEth, model.RoundBoth, 10*time.Millisecond)
	}
	for range 2 * saturationTicks { // the measurement's queue
		te.roundRTT(t, guidEth, model.RoundBoth, 300*time.Millisecond)
		te.clk.Add(time.Second)
		trickle.AddRx(50000)
		te.tick()
	}
	release()
	te.pumpMeasured(t, guidEth)
	te.clk.Add(time.Second)
	trickle.AddRx(50000)
	te.tick() // the newest probe answer still shows the measurement's queue
	te.roundRTT(t, guidEth, model.RoundBoth, 10*time.Millisecond)
	te.clk.Add(time.Second)
	trickle.AddRx(50000)
	te.tick()
	if got := te.stats.Link(guidEth).CapRx; got < 39e6 {
		t.Fatalf("CapRx %.4g after the measurement, want the measured 40e6", got)
	}
}
