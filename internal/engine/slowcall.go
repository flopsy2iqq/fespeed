package engine

import (
	"errors"
	"strconv"
	"sync/atomic"
	"time"
)

// System calls of the loop that can block for long run through osCall: at
// boot wintun.CreateAdapter waits for Plug and Play and wfp.Open for the
// Base Filtering Engine, and the route and DNS calls wait for their services.
// The loop is waiting then, not hung, so it keeps its watchdog heartbeat
// (spec 11), but only up to tune.callLimit: a call that never returns fails
// the step instead of keeping the loop forever.

// callGroup serializes the calls into one part of Windows. A call given up
// after the limit keeps running and keeps its group stuck until it returns;
// meanwhile every new call of the group fails at once with errCallBusy, so a
// stuck adapter, firewall or route call never runs twice in parallel and
// never overlaps the cleanup of its own late result.
type callGroup struct{ stuck atomic.Bool }

// idle reports whether no call of the group is still running after its
// limit.
func (g *callGroup) idle() bool { return !g.stuck.Load() }

// callGroups are the groups of the loop's slow system calls.
type callGroups struct {
	adapter   callGroup // tun.Cleanup, tun.Open, the capture routes
	subnet    callGroup // the free /30 for the adapter
	firewall  callGroup // wfp.Open and the IPv6 block of a session
	multicast callGroup // the multicast routes on the primary source
	dns       callGroup // the DNS cache flush
}

// errCallBusy: an earlier call of the same group did not return yet. The
// text is shown in the GUI as part of a pause detail.
var errCallBusy = errors.New("Windows ещё не завершила предыдущий вызов")

// callTimeoutError: the call did not return within the limit. The text is
// shown in the GUI as part of a pause detail.
type callTimeoutError struct{ limit time.Duration }

func (e *callTimeoutError) Error() string {
	return "Windows не ответила за " + strconv.FormatFloat(e.limit.Seconds(), 'f', -1, 64) + " с"
}

// timedOut reports whether err is the limit of osCall.
func timedOut(err error) bool {
	var te *callTimeoutError
	return errors.As(err, &te)
}

// osCall runs call on its own goroutine and waits for it on the loop,
// beating the loop's watchdog heartbeat every tune.callBeat. When the call
// does not return within tune.callLimit, osCall returns a
// *callTimeoutError and the group stays stuck; the call goes on, and when it
// returns, late (when not nil) gets its result to clean up, such as closing
// an adapter that opened after all. The group is free again once late
// returned, and the loop is woken to retry. A call of a stuck group is not
// made: osCall returns errCallBusy at once.
func osCall[T any](e *Engine, g *callGroup, call func() (T, error), late func(T, error)) (T, error) {
	var zero T
	if g.stuck.Load() {
		return zero, errCallBusy
	}
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := call()
		done <- result{v, err}
	}()
	beat := time.NewTicker(e.tune.callBeat)
	defer beat.Stop()
	limit := time.NewTimer(e.tune.callLimit)
	defer limit.Stop()
	for {
		select {
		case r := <-done:
			return r.v, r.err
		case <-beat.C:
			if e.loopBeat != nil {
				e.loopBeat()
			}
		case <-limit.C:
			g.stuck.Store(true)
			go func() {
				r := <-done
				if late != nil {
					late(r.v, r.err)
				}
				g.stuck.Store(false)
				signal(e.kick)
			}()
			return zero, &callTimeoutError{limit: e.tune.callLimit}
		}
	}
}

// osCallErr is osCall for a call that only returns an error.
func (e *Engine) osCallErr(g *callGroup, call func() error, late func(error)) error {
	var lateResult func(struct{}, error)
	if late != nil {
		lateResult = func(_ struct{}, err error) { late(err) }
	}
	_, err := osCall(e, g, func() (struct{}, error) { return struct{}{}, call() }, lateResult)
	return err
}
