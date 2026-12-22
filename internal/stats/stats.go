// Package stats keeps per-source byte rates, the capacity estimate of spec
// 6.3 and the registry of live flows. Byte accounting on the data path is
// lock-free; everything time-based is computed by Tick, once per second.
// Every rate is in bits per second.
package stats

import (
	"math"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

const (
	// Capacity estimate (spec 6.3). A new link starts at the floor: only a
	// measured rate raises the estimate, so a slow link never looks as fast
	// as a busy link that already proved more.
	minCapBps = 1e6
	// peakTicks is the window (in 1 s ticks) whose peak 3 s rate a saturated
	// link's estimate drops to.
	peakTicks = 10
	capDecay  = 0.98 // per minute without a higher rate

	// shortWindow and longWindow are the windows of the 1 s and 3 s rates.
	shortWindow = time.Second
	longWindow  = 3 * time.Second

	// A bulk flow is active when it received more than activeBytes within activeWindow.
	activeBytes  = 1024
	activeWindow = 5 * time.Second

	// sampleRing is the number of per-tick samples kept per link and flow; at
	// one tick per second it covers activeWindow with room to spare.
	sampleRing = 8
)

// LinkRates is the per-source view used by the balancer and the snapshot.
type LinkRates struct {
	Rx1, Tx1, Rx3, Tx3 float64 // bits/s over 1 s and 3 s
	CapRx, CapTx       float64 // capacity estimate, bits/s
	LastRx             time.Time
	ActiveBulk         int // bulk/p2p flows with > 1 KB received in the last 5 s
	ActiveSensitive    int // sensitive flows with > 1 KB received in the last 5 s
	Flows              int // live flows on the link
	Sensitive          int // live sensitive flows on the link
}

// FlowMeta describes a flow. Host and Link may change during its life.
type FlowMeta struct {
	Proto    model.Proto
	Src, Dst netip.AddrPort
	Host     string
	Process  string
	Class    model.FlowClass
	Link     model.LinkID
}

// counters are the lock-free byte counters of one link.
type counters struct {
	rx, tx atomic.Uint64
	lastRx atomic.Int64 // nanoseconds since Registry.base, 0 = never
}

// sample is a snapshot of cumulative byte counts taken by Tick.
type sample struct {
	at     time.Time
	rx, tx uint64
}

// ring is a short history of samples, oldest first.
type ring []sample

func (r *ring) push(s sample) {
	if len(*r) == sampleRing {
		copy(*r, (*r)[1:])
		*r = (*r)[:sampleRing-1]
	}
	*r = append(*r, s)
}

func (r ring) last() sample { return r[len(r)-1] }

// base returns the newest sample at least window old, or the oldest sample
// when none is that old (a young link or flow).
func (r ring) base(now time.Time, window time.Duration) sample {
	limit := now.Add(-window)
	for i := len(r) - 1; i >= 0; i-- {
		if !r[i].at.After(limit) {
			return r[i]
		}
	}
	return r[0]
}

// bps converts a byte delta over dt to bits per second.
func bps(bytes uint64, dt time.Duration) float64 {
	if dt <= 0 {
		return 0
	}
	return float64(bytes) * 8 / dt.Seconds()
}

type link struct {
	c        *counters
	samples  ring
	lastTick time.Time

	rx1, tx1, rx3, tx3 float64
	capRx, capTx       float64
	// peakRx/peakTx hold the 3 s rates of the last peakTicks ticks; a
	// saturated link drops to their maximum, not to a momentary trough.
	peakRx, peakTx  [peakTicks]float64
	peakIdx         int
	activeBulk      int
	activeSensitive int
}

// Registry holds the links and the live flows.
type Registry struct {
	now func() time.Time
	// base is the reference of the lock-free LastRx offsets. Offsets taken
	// from now() keep the monotonic clock reading when converted back, so
	// LastRx compares correctly with time.Now() across wall-clock steps. It
	// lies 1 ns before the creation time so that 0 can mean "never".
	base   time.Time
	nextID atomic.Uint64

	mu    sync.Mutex
	links map[model.LinkID]*link
	flows map[uint64]*Flow
}

// New returns an empty registry; now nil means time.Now.
func New(now func() time.Time) *Registry {
	if now == nil {
		now = time.Now
	}
	return &Registry{
		now:   now,
		base:  now().Add(-time.Nanosecond),
		links: make(map[model.LinkID]*link),
		flows: make(map[uint64]*Flow),
	}
}

// AddLink starts accounting for a link with the capacity floor. Live flows
// that name the link are attached to it. Adding a known link does nothing.
func (r *Registry) AddLink(id model.LinkID) {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.links[id]; ok {
		return
	}
	l := &link{
		c:        &counters{},
		lastTick: now,
		capRx:    minCapBps,
		capTx:    minCapBps,
	}
	l.samples.push(sample{at: now})
	r.links[id] = l
	for _, f := range r.flows {
		if f.linkID() == id {
			f.link.Store(l.c)
		}
	}
}

// RemoveLink forgets a link and its rates. Flows on it keep their own byte
// counts; they are attached again if the link is added back.
func (r *Registry) RemoveLink(id model.LinkID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.links, id)
}

// Tick must be called once per second. It derives the 1 s and 3 s rates from
// the byte counters, updates the capacity estimate per direction as
// cap = max(1e6, rate3s, capPrev * 0.98^(dt/60s)) and recounts ActiveBulk
// and ActiveSensitive.
func (r *Registry) Tick() {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()

	for _, l := range r.links {
		prev := l.samples.last()
		if !now.After(prev.at) {
			continue
		}
		cur := sample{at: now, rx: l.c.rx.Load(), tx: l.c.tx.Load()}
		l.rx1 = bps(cur.rx-prev.rx, now.Sub(prev.at))
		l.tx1 = bps(cur.tx-prev.tx, now.Sub(prev.at))
		b := l.samples.base(now, longWindow)
		l.rx3 = bps(cur.rx-b.rx, now.Sub(b.at))
		l.tx3 = bps(cur.tx-b.tx, now.Sub(b.at))

		decay := math.Pow(capDecay, now.Sub(l.lastTick).Minutes())
		l.capRx = max(minCapBps, l.rx3, l.capRx*decay)
		l.capTx = max(minCapBps, l.tx3, l.capTx*decay)
		l.lastTick = now
		l.peakRx[l.peakIdx], l.peakTx[l.peakIdx] = l.rx3, l.tx3
		l.peakIdx = (l.peakIdx + 1) % peakTicks
		l.samples.push(cur)
		l.activeBulk, l.activeSensitive = 0, 0
	}

	for _, f := range r.flows {
		prev := f.samples.last()
		if !now.After(prev.at) {
			continue
		}
		cur := sample{at: now, rx: f.rx.Load(), tx: f.tx.Load()}
		b := f.samples.base(now, longWindow)
		f.rxBps = bps(cur.rx-b.rx, now.Sub(b.at))
		active := cur.rx-f.samples.base(now, activeWindow).rx > activeBytes
		f.samples.push(cur)

		m := f.Meta()
		if !active {
			continue
		}
		if l := r.links[m.Link]; l != nil {
			switch {
			case m.Class.IsBulkLike():
				l.activeBulk++
			case m.Class == model.ClassSensitive:
				l.activeSensitive++
			}
		}
	}
}

// Saturated tells the registry that the link is saturated in one direction
// (queueing delay grows while it carries traffic). The capacity estimate of
// that direction drops at once to max(1e6, peak 3 s rate of the last 10 s),
// never rising; the normal rule (rises with rate, 2 %/min decay) continues
// afterwards.
func (r *Registry) Saturated(id model.LinkID, rx bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.links[id]
	if l == nil {
		return
	}
	// Tick keeps the estimate at or above every 3 s rate it sees, but a
	// measurement (SetMeasured) may have put it below a peak still in the
	// window: the measurement is the newer evidence, so the estimate only
	// ever drops here.
	if rx {
		l.capRx = min(l.capRx, max(minCapBps, slices.Max(l.peakRx[:])))
	} else {
		l.capTx = min(l.capTx, max(minCapBps, slices.Max(l.peakTx[:])))
	}
}

// SetMeasured seeds the receive capacity of id from an active measurement: CapRx becomes max(1e6, bps). The normal rules continue afterwards.
//
// The measurement is the newest evidence of what the link can carry, so it
// replaces the estimate also when that is higher. Its bytes never pass
// through the registry, so Tick does not count them a second time. A rate
// that is not finite is ignored.
func (r *Registry) SetMeasured(id model.LinkID, rxBps float64) {
	if math.IsNaN(rxBps) || math.IsInf(rxBps, 0) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if l := r.links[id]; l != nil {
		l.capRx = max(minCapBps, rxBps)
	}
}

// Link returns the current view of a link; the zero value when it is unknown.
func (r *Registry) Link(id model.LinkID) LinkRates {
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.links[id]
	if l == nil {
		return LinkRates{}
	}
	lr := LinkRates{
		Rx1: l.rx1, Tx1: l.tx1, Rx3: l.rx3, Tx3: l.tx3,
		CapRx: l.capRx, CapTx: l.capTx,
		LastRx:          r.timeAt(l.c.lastRx.Load()),
		ActiveBulk:      l.activeBulk,
		ActiveSensitive: l.activeSensitive,
	}
	for _, f := range r.flows {
		m := f.Meta()
		if m.Link != id {
			continue
		}
		lr.Flows++
		if m.Class == model.ClassSensitive {
			lr.Sensitive++
		}
	}
	return lr
}

// LastRx returns when the link last received bytes, the zero time when never
// or when the link is unknown. It is Link(id).LastRx without counting the
// flows, for callers on the connect path.
func (r *Registry) LastRx(id model.LinkID) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c := r.countersFor(id); c != nil {
		return r.timeAt(c.lastRx.Load())
	}
	return time.Time{}
}

// StartFlow registers a live flow and returns it; call End when it closes.
func (r *Registry) StartFlow(m FlowMeta) *Flow {
	now := r.now()
	f := &Flow{
		r:       r,
		id:      r.nextID.Add(1),
		started: now,
		meta:    m,
	}
	f.samples.push(sample{at: now})
	r.mu.Lock()
	defer r.mu.Unlock()
	if l := r.links[m.Link]; l != nil {
		f.link.Store(l.c)
	}
	r.flows[f.id] = f
	return f
}

// Flows returns the live flows, highest RxBps first (RxBps is the 3 s rate
// as of the last Tick).
func (r *Registry) Flows() []model.FlowInfo {
	r.mu.Lock()
	out := make([]model.FlowInfo, 0, len(r.flows))
	for _, f := range r.flows {
		m := f.Meta()
		out = append(out, model.FlowInfo{
			ID:        f.id,
			Proto:     m.Proto.String(),
			Src:       m.Src.String(),
			Dst:       m.Dst.String(),
			Host:      m.Host,
			Process:   m.Process,
			Class:     m.Class.String(),
			Link:      m.Link,
			RxBytes:   f.rx.Load(),
			TxBytes:   f.tx.Load(),
			RxBps:     f.rxBps,
			StartedMs: f.started.UnixMilli(),
		})
	}
	r.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].RxBps != out[j].RxBps {
			return out[i].RxBps > out[j].RxBps
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// FlowsOn returns the live flows currently on a link, oldest first.
func (r *Registry) FlowsOn(id model.LinkID) []*Flow {
	r.mu.Lock()
	var out []*Flow
	for _, f := range r.flows {
		if f.linkID() == id {
			out = append(out, f)
		}
	}
	r.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

// Counts returns the number of live flows by class; bulk includes p2p.
func (r *Registry) Counts() (sensitive, bulk int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range r.flows {
		switch c := f.Meta().Class; {
		case c == model.ClassSensitive:
			sensitive++
		case c.IsBulkLike():
			bulk++
		}
	}
	return sensitive, bulk
}

func (r *Registry) remove(f *Flow) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.flows, f.id)
}

// countersFor returns the counters of a link, nil when it is unknown. The
// caller holds r.mu.
func (r *Registry) countersFor(id model.LinkID) *counters {
	if l := r.links[id]; l != nil {
		return l.c
	}
	return nil
}

// sinceBase returns the current time as an offset from r.base.
func (r *Registry) sinceBase() int64 { return int64(r.now().Sub(r.base)) }

// timeAt converts an offset from r.base back to a time; 0 is the zero time.
func (r *Registry) timeAt(ns int64) time.Time {
	if ns <= 0 {
		return time.Time{}
	}
	return r.base.Add(time.Duration(ns))
}

// storeLater raises v to ns unless it already holds a later time.
func storeLater(v *atomic.Int64, ns int64) {
	for {
		old := v.Load()
		if old >= ns || v.CompareAndSwap(old, ns) {
			return
		}
	}
}
