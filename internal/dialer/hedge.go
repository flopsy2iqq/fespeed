package dialer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// Attempt is one connection attempt of a hedged dial.
type Attempt struct {
	Link  Link
	After time.Duration // start offset; Attempts[0].After is ignored (0)
}

// LinkError is a failed attempt through one link.
type LinkError struct {
	Link model.LinkID
	Fail Failure
	Err  error
}

func (e LinkError) Error() string {
	return fmt.Sprintf("link %s: %s: %v", e.Link, e.Fail, e.Err)
}

func (e LinkError) Unwrap() error { return e.Err }

// Result is the outcome of DialHedged.
type Result struct {
	Conn       *net.TCPConn
	Link       model.LinkID
	ConnectRTT time.Duration
	Errors     []LinkError // failures seen before the winner (or all failures)
	// Overtaken lists links whose attempts started before the winner's and
	// were still connecting when it won: a hedge beat them. The relay counts
	// them as connect timeouts for suspicion (spec 6.4).
	Overtaken []model.LinkID
}

// dialAttempt dials one attempt. Tests replace it.
var dialAttempt = DialTCP

type attemptResult struct {
	idx  int
	conn *net.TCPConn
	err  error
	rtt  time.Duration
}

// DialHedged starts Attempts[0] at once and each next attempt at its After
// offset, or at once when every running attempt has failed retryably. A
// Refused failure is final: cancel the rest, return it. The first success
// wins; every other in-flight or later connection is closed. budget bounds the
// whole call (spec: 10 s); budget <= 0 leaves only ctx as the bound.
//
// On failure the returned error wraps the last failure, so Classify(err)
// gives its class; when ctx or the budget ends the call it wraps ctx.Err().
func DialHedged(ctx context.Context, dst netip.AddrPort, attempts []Attempt, budget time.Duration) (Result, error) {
	if len(attempts) == 0 {
		return Result{}, fmt.Errorf("dialer: dial %v: no attempts", dst)
	}
	var cancel context.CancelFunc
	if budget > 0 {
		ctx, cancel = context.WithTimeout(ctx, budget)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	defer cancel()

	h := &hedge{
		ctx:      ctx,
		dst:      dst,
		attempts: attempts,
		start:    time.Now(),
		results:  make(chan attemptResult, len(attempts)),
		inflight: make([]bool, len(attempts)),
		started:  make([]time.Time, len(attempts)),
	}
	return h.run()
}

type hedge struct {
	ctx      context.Context
	dst      netip.AddrPort
	attempts []Attempt
	start    time.Time
	results  chan attemptResult // buffered: senders never block
	next     int                // index of the next attempt to launch
	inflight []bool
	started  []time.Time
	running  int
	res      Result
}

func (h *hedge) run() (Result, error) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	var timerC <-chan time.Time
	// arm schedules the next pending attempt at its offset from the start.
	arm := func() {
		timer.Stop()
		timerC = nil
		if h.next < len(h.attempts) {
			timer.Reset(max(h.attempts[h.next].After-time.Since(h.start), 0))
			timerC = timer.C
		}
	}

	h.launch()
	arm()
	for {
		select {
		case <-timerC:
			h.launch()
			arm()
		case r := <-h.results:
			if done, err := h.handle(r); done {
				return h.finish(err)
			}
			if h.running > 0 {
				continue
			}
			if h.next == len(h.attempts) {
				last := h.res.Errors[len(h.res.Errors)-1]
				return h.finish(fmt.Errorf("dialer: dial %v: %w", h.dst, last))
			}
			if h.res.Errors[len(h.res.Errors)-1].Fail.Retryable() {
				h.launch()
				arm()
			}
		case <-h.ctx.Done():
			// Prefer anything that already finished, a success above all.
			for drained := false; !drained; {
				select {
				case r := <-h.results:
					if done, err := h.handle(r); done {
						return h.finish(err)
					}
				default:
					drained = true
				}
			}
			err := h.ctx.Err()
			for i, on := range h.inflight {
				if on {
					h.res.Errors = append(h.res.Errors, LinkError{Link: h.attempts[i].Link.ID, Fail: Classify(err), Err: err})
				}
			}
			return h.finish(fmt.Errorf("dialer: dial %v: %w", h.dst, err))
		}
	}
}

func (h *hedge) launch() {
	i := h.next
	h.next++
	h.inflight[i] = true
	h.started[i] = time.Now()
	h.running++
	l := h.attempts[i].Link
	// Read the hook here, not in the goroutine: a goroutine that starts late
	// would otherwise race with a test restoring it.
	dial := dialAttempt
	go func() {
		t0 := time.Now()
		c, err := dial(h.ctx, l, h.dst)
		h.results <- attemptResult{idx: i, conn: c, err: err, rtt: time.Since(t0)}
	}()
}

// handle records one finished attempt. done is true when the call is decided:
// a winner (err == nil) or a final refusal.
func (h *hedge) handle(r attemptResult) (done bool, err error) {
	h.inflight[r.idx] = false
	h.running--
	id := h.attempts[r.idx].Link.ID
	if r.err == nil && r.conn == nil {
		r.err = errors.New("dialer: dial returned no connection")
	}
	if r.err != nil && r.conn != nil {
		r.conn.Close()
	}
	if r.err == nil {
		h.res.Conn = r.conn
		h.res.Link = id
		h.res.ConnectRTT = r.rtt
		for j, on := range h.inflight {
			if on && j != r.idx && h.started[j].Before(h.started[r.idx]) {
				h.res.Overtaken = append(h.res.Overtaken, h.attempts[j].Link.ID)
			}
		}
		return true, nil
	}
	le := LinkError{Link: id, Fail: Classify(r.err), Err: r.err}
	h.res.Errors = append(h.res.Errors, le)
	if le.Fail == FailRefused {
		return true, fmt.Errorf("dialer: dial %v: %w", h.dst, le)
	}
	return false, nil
}

// finish returns the result and closes every connection that still arrives
// from attempts that are running. The caller's deferred cancel stops them.
func (h *hedge) finish(err error) (Result, error) {
	if n := h.running; n > 0 {
		results := h.results
		go func() {
			for range n {
				if r := <-results; r.conn != nil {
					r.conn.Close()
				}
			}
		}()
	}
	if err != nil {
		h.res.Conn = nil
		h.res.Link = ""
	}
	return h.res, err
}
