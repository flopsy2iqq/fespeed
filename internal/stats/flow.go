package stats

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// Flow is one live relayed flow. AddRx and AddTx are lock-free and meant for
// the data path; the other methods take a short lock.
type Flow struct {
	r       *Registry
	id      uint64
	started time.Time

	rx, tx atomic.Uint64
	lastRx atomic.Int64             // nanoseconds since Registry.base, 0 = never
	link   atomic.Pointer[counters] // counters of the current link, nil when unknown
	ended  atomic.Bool

	mu      sync.Mutex
	meta    FlowMeta
	abort   func()
	aborted bool // Abort was called; abort functions run at once from then on

	// Owned by Registry.Tick under Registry.mu.
	samples ring
	rxBps   float64
}

// ID returns the registry-unique flow id (never 0).
func (f *Flow) ID() uint64 { return f.id }

// Meta returns a copy of the flow description.
func (f *Flow) Meta() FlowMeta {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.meta
}

func (f *Flow) linkID() model.LinkID {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.meta.Link
}

// AddRx counts n bytes received from the remote side. It also updates the
// counters and LastRx of the flow's link. Lock-free.
func (f *Flow) AddRx(n int) {
	if n <= 0 {
		return
	}
	now := f.r.sinceBase()
	f.rx.Add(uint64(n))
	storeLater(&f.lastRx, now)
	if c := f.link.Load(); c != nil {
		c.rx.Add(uint64(n))
		storeLater(&c.lastRx, now)
	}
}

// AddTx counts n bytes sent to the remote side. Lock-free.
func (f *Flow) AddTx(n int) {
	if n <= 0 {
		return
	}
	f.tx.Add(uint64(n))
	if c := f.link.Load(); c != nil {
		c.tx.Add(uint64(n))
	}
}

// RxBytes returns the bytes received so far.
func (f *Flow) RxBytes() uint64 { return f.rx.Load() }

// TxBytes returns the bytes sent so far.
func (f *Flow) TxBytes() uint64 { return f.tx.Load() }

// SetLink moves the flow to another link; later bytes count there.
func (f *Flow) SetLink(id model.LinkID) {
	f.r.mu.Lock()
	defer f.r.mu.Unlock()
	f.mu.Lock()
	f.meta.Link = id
	f.mu.Unlock()
	f.link.Store(f.r.countersFor(id))
}

// SetHost records the host name once it is known.
func (f *Flow) SetHost(h string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.meta.Host = h
}

// SetAbort sets the function that Abort calls; a later call replaces it. When
// the flow was already aborted (Abort ran before the relay could set its
// function, for example while it was still dialing), fn is called at once,
// synchronously, so the flow cannot escape the reset. A nil fn clears the
// function.
func (f *Flow) SetAbort(fn func()) {
	f.mu.Lock()
	if f.aborted {
		f.mu.Unlock()
		if fn != nil {
			fn()
		}
		return
	}
	f.abort = fn
	f.mu.Unlock()
}

// Abort marks the flow aborted and calls its abort function, outside any
// lock. Only the first call has an effect; a function set later by SetAbort
// runs at once. Every abort function is called at most once.
func (f *Flow) Abort() {
	f.mu.Lock()
	if f.aborted {
		f.mu.Unlock()
		return
	}
	f.aborted = true
	fn := f.abort
	f.abort = nil
	f.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// LastRx returns when the flow last received bytes, zero when never.
func (f *Flow) LastRx() time.Time { return f.r.timeAt(f.lastRx.Load()) }

// End removes the flow from the registry. It is idempotent.
func (f *Flow) End() {
	if f.ended.Swap(true) {
		return
	}
	f.r.remove(f)
}
