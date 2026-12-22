package links

import (
	"sync"
	"time"
)

// coalescer turns bursts of kick calls into single signals on out (capacity
// 1, never blocks). A signal is sent delay after the last kick of a burst, but
// no later than maxWait after its first kick, so a continuous stream of events
// cannot starve the receiver.
type coalescer struct {
	delay   time.Duration
	maxWait time.Duration
	out     chan struct{}

	mu      sync.Mutex
	timer   *time.Timer
	gen     uint64    // identifies the live timer; stale timer callbacks do nothing
	first   time.Time // first kick of the pending burst
	stopped bool
}

func newCoalescer(delay, maxWait time.Duration) *coalescer {
	if maxWait < delay {
		maxWait = delay
	}
	return &coalescer{delay: delay, maxWait: maxWait, out: make(chan struct{}, 1)}
}

// kick records an event. Safe for concurrent use.
func (c *coalescer) kick() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return
	}
	now := time.Now()
	if c.timer == nil {
		c.first = now
		c.arm(c.delay)
		return
	}
	// Push the deadline back, but never past first+maxWait.
	wait := c.delay
	if limit := c.first.Add(c.maxWait).Sub(now); limit < wait {
		wait = limit
	}
	if wait <= 0 {
		return // the pending timer fires at the max-wait limit anyway
	}
	c.timer.Stop()
	c.arm(wait)
}

// arm starts a new timer; c.mu must be held.
func (c *coalescer) arm(d time.Duration) {
	c.gen++
	g := c.gen
	c.timer = time.AfterFunc(d, func() { c.fire(g) })
}

func (c *coalescer) fire(g uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped || g != c.gen {
		return
	}
	c.timer = nil
	select {
	case c.out <- struct{}{}:
	default: // a signal is already pending; the receiver will re-read state
	}
}

// stop cancels a pending signal and ignores later kicks. Idempotent.
func (c *coalescer) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stopped = true
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
}
