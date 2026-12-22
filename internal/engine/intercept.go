package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/dnsproxy"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/netstack"
	"github.com/flopsy2iqq/fespeed/internal/relay"
	"github.com/flopsy2iqq/fespeed/internal/setuplock"
	"github.com/flopsy2iqq/fespeed/internal/tun"
)

// WFP retry delays while interception runs without its firewall (spec 6.9).
const (
	minFirewallRetry = 5 * time.Second
	maxFirewallRetry = 60 * time.Second
)

// mcastRetryAfter spaces the attempts to put the multicast routes on the
// primary source after a failure.
const mcastRetryAfter = 5 * time.Second

// interception is a running capture of the machine's IPv4 traffic (spec 7).
// It is owned by the loop.
type interception struct {
	dev    tunDevice
	stack  netStack
	dns    *dnsproxy.Server
	relay  flowRelay
	icmp   icmpProxy
	fw     firewall // nil while WFP could not be opened
	cancel context.CancelFunc
	runErr chan error // the result of stack.Run
	ran    bool       // stack.Run was started
	exited bool       // runErr was received
	routes bool       // capture routes were added
	// devLate: a call on the adapter did not return in time; that call
	// closes the adapter when it returns (Close would wait for it).
	devLate bool
	beats   *tunBeats
	unbeat  []func()

	v6          []uint64 // LUIDs of the IPv6 block rules in place
	mcast       uint64   // the LUID the multicast routes are on, 0 when none
	mcastFailed uint64   // the LUID of the last failed attempt
	mcastRetry  time.Time
	wfpRetry    time.Time
	wfpBackoff  time.Duration
}

// startError is a failed step of the start sequence. Step is Russian text
// for the pause detail shown in the GUI; kind sets the wait before the retry.
type startError struct {
	step string
	err  error
	kind failKind
}

func (e *startError) Error() string {
	return fmt.Sprintf("engine: start interception: %s: %v", e.step, e.err)
}

func (e *startError) Unwrap() error { return e.err }

// openFailKind is the failKind of a failed openTun.
func openFailKind(err error) failKind {
	switch {
	case errors.Is(err, tun.ErrDriverBroken):
		return failDriver
	case errors.Is(err, tun.ErrOtherInstance), errors.Is(err, setuplock.ErrBusy), errors.Is(err, errCallBusy):
		return failQuick // the adapter was not touched
	}
	return failAdapter
}

// startFailKind is the failKind of an error of startInterception.
func startFailKind(err error) failKind {
	var se *startError
	if errors.As(err, &se) {
		return se.kind
	}
	return failAdapter
}

// pauseDetail is the GUI text for a failure.
func pauseDetail(err error) string {
	var se *startError
	if errors.As(err, &se) {
		return se.step + ": " + se.err.Error()
	}
	return err.Error()
}

// evaluate applies the pause decision: start or stop interception.
func (e *Engine) evaluate() {
	now := e.now()
	cfg := e.config()
	enabled := 0
	for _, s := range cfg.Sources {
		if s.Enabled {
			enabled++
		}
	}
	anyUp, anyLimited, anyProbing := e.healthCounts()
	in := pauseInputs{
		now:           now,
		active:        e.ic != nil,
		power:         cfg.Power,
		force:         e.o.ForcePause,
		enabled:       enabled,
		forwarding:    e.fwdLink != "",
		forwardingWho: e.fwdWho,
		loopUntil:     e.loopUntil(),
		otherVPN:      e.vpnWho != "",
		otherVPNWho:   e.vpnWho,
		anyUp:         anyUp,
		anyLimited:    anyLimited,
		anyProbing:    anyProbing,
	}
	reason, detail := e.pause.decide(in)
	switch {
	case reason == model.PauseNone && e.ic == nil:
		if err := e.startInterception(); err != nil {
			e.log.Error("interception did not start", "err", err)
			e.pause.fail(now, startFailKind(err), errors.New(pauseDetail(err)))
			r, d := e.pause.decide(in)
			e.pause.set(r, d)
			if r == model.PauseDriver {
				e.log.Error("the Wintun driver is broken, no more attempts until the user asks", "attempts", driverAttempts)
			}
			return
		}
		e.pause.started(now)
		e.pause.set(model.PauseNone, "")
		e.log.Info("interception started")
	case reason != model.PauseNone && e.ic != nil:
		e.log.Info("interception paused", "reason", string(reason), "detail", detail)
		e.stopInterception()
		e.pause.set(reason, detail)
	case e.ic == nil:
		if reason != e.pause.reason || detail != e.pause.detail {
			e.log.Info("interception waiting", "reason", string(reason), "detail", detail)
		}
		e.pause.set(reason, detail)
	}
}

// loopUntil is the end of the loop pause: the last loop packet plus
// loopHold, zero when there was none.
func (e *Engine) loopUntil() time.Time {
	last := e.lastLoop.Load()
	if last == 0 {
		return time.Time{}
	}
	return time.Unix(0, last).Add(loopHold)
}

// loopActive reports whether a loop packet was seen within loopHold.
func (e *Engine) loopActive(now time.Time) bool {
	return now.Before(e.loopUntil())
}

// onLoop is the netstack Loop callback: a packet from the TUN carried the
// address of a source (spec 7). It runs on the read loop and must be quick.
func (e *Engine) onLoop(src netip.Addr) {
	e.lastLoop.Store(e.now().UnixNano())
	signal(e.kick)
}

// startInterception runs spec 7 steps 2-8. Any failure rolls back what was
// done and returns a *startError. The system calls that may block for long
// (adapter, WFP, routes, DNS cache) run through osCall, so a slow start keeps
// the loop's heartbeat and a stuck one fails after tune.callLimit.
func (e *Engine) startInterception() (err error) {
	if err := e.osCallErr(&e.calls.adapter, e.sys.tunCleanup, nil); err != nil {
		e.log.Warn("cleanup before start failed", "err", err)
	}
	prefix, err := osCall(e, &e.calls.subnet, e.sys.chooseSubnet, nil)
	if err != nil {
		return &startError{"нет свободной подсети для адаптера", err, failQuick}
	}
	dev, err := osCall(e, &e.calls.adapter, func() (tunDevice, error) { return e.sys.openTun(prefix) },
		func(d tunDevice, err error) {
			if err == nil && d != nil {
				e.log.Warn("the adapter opened after the start gave up on it, closing it")
				_ = d.Close()
			}
		})
	if err != nil {
		return &startError{"не удалось создать адаптер fespeed", err, openFailKind(err)}
	}
	ic := &interception{dev: dev, beats: &tunBeats{}}
	defer func() {
		if err != nil {
			e.teardown(ic)
		}
	}()

	ic.dns = dnsproxy.New(dnsproxy.Options{
		DialBest:      e.dialBest,
		DialPrimary:   e.dialPrimary,
		PrimaryDNS:    e.primaryDNS,
		BestDNS:       e.bestDNS,
		LocalSuffixes: e.localSuffixes,
		OnAnswer:      e.names.AddDNS,
		Now:           e.now,
		Log:           e.log,
	})
	// The relay and the ICMP proxy write through the stack, which needs
	// their handlers: the stack is assigned before Run starts any flow.
	var st netStack
	writeRaw := func(pkt []byte) error { return st.WriteRaw(pkt) }
	ic.relay = e.sys.newRelay(relay.Deps{
		Balancer:   e.bal,
		Names:      e.names,
		Classifier: e.class,
		Stats:      e.stats,
		Sources:    sourceView{e},
		Health:     healthView{e},
		ProcLookup: e.procLookup,
		DNS:        ic.dns,
		WriteRaw:   writeRaw,
		Now:        e.now,
		Log:        e.log,
	})
	ic.icmp = e.sys.newICMP(writeRaw, e.icmpSource, e.log)
	st, err = e.sys.newStack(beatDevice{tunDevice: dev, beats: ic.beats}, netstack.Handlers{
		TCP:      ic.relay.HandleTCP,
		UDP:      ic.relay.HandleUDP,
		ICMPEcho: ic.icmp.Handle,
		Loop:     e.onLoop,
	}, netstack.Options{
		TunAddr:   dev.Addr(),
		LinkAddrs: e.linkAddrs,
		Log:       e.log,
	})
	if err != nil {
		return &startError{"не удалось запустить сетевой стек", err, failAdapter}
	}
	ic.stack = st
	ctx, cancel := context.WithCancel(e.baseCtx)
	ic.cancel = cancel
	ic.runErr = make(chan error, 1)
	ic.ran = true
	go func() { ic.runErr <- st.Run(ctx) }()

	e.openFirewall(ic)
	err = e.osCallErr(&e.calls.adapter, dev.AddCaptureRoutes, func(error) {
		// The rollback left the adapter to this call; its routes, if it
		// added them after all, go with it.
		_ = dev.Close()
	})
	if err != nil {
		ic.devLate = timedOut(err)
		return &startError{"не удалось добавить маршруты перехвата", err, failAdapter}
	}
	ic.routes = true
	e.ic = ic
	e.syncMulticast()
	e.flushDNS()
	// The TUN heartbeats start with the synthetic probe, which keeps an idle
	// adapter beating: until the capture routes were in place nothing had to
	// reach it, and a slow step above must not look like a hung TUN loop.
	beatRead, unRead := e.wd.Register("tun read")
	beatWrite, unWrite := e.wd.Register("tun write")
	ic.unbeat = []func(){unRead, unWrite}
	ic.beats.read.Store(&beatRead)
	ic.beats.write.Store(&beatWrite)
	dnsAddr := netip.AddrPortFrom(dev.DNSAddr(), 53)
	e.wdTarget.Store(&dnsAddr)
	return nil
}

// flushDNS empties the Windows DNS cache; a failure only warns.
func (e *Engine) flushDNS() {
	if err := e.osCallErr(&e.calls.dns, e.sys.flushDNS, nil); err != nil {
		e.log.Warn("flushing the DNS cache failed", "err", err)
	}
}

// openFirewall opens the WFP session and installs the IPv6 block (spec 6.9,
// 6.10). A failure only warns (dns-unprotected); the loop retries with a
// growing pause.
func (e *Engine) openFirewall(ic *interception) {
	fw, err := osCall(e, &e.calls.firewall, func() (firewall, error) {
		return e.sys.openFirewall(e.o.ExePath, ic.dev.LUID(), e.log)
	}, func(fw firewall, err error) {
		if err == nil && fw != nil {
			e.log.Warn("the WFP session opened after it was given up, closing it")
			_ = fw.Close()
		}
	})
	if err != nil {
		e.firewallFailed(ic, err)
		return
	}
	luids := e.blockLUIDs()
	err = e.setIPv6Block(fw, luids)
	if timedOut(err) {
		e.firewallFailed(ic, err)
		return
	}
	ic.fw = fw
	ic.wfpBackoff = 0
	if err != nil {
		e.log.Warn("IPv6 block failed", "err", err)
		return
	}
	ic.v6 = luids
}

// setIPv6Block replaces the IPv6 block rules of fw. When the call does not
// return in time the session belongs to it: it closes the session when it
// returns, and the caller must drop it (firewallFailed), since closing it now
// would wait for the call.
func (e *Engine) setIPv6Block(fw firewall, luids []uint64) error {
	return e.osCallErr(&e.calls.firewall, func() error { return fw.SetIPv6Block(luids) }, func(error) {
		_ = fw.Close()
	})
}

// firewallFailed records that interception runs without a WFP session
// (dns-unprotected) and schedules the next attempt with a growing pause.
func (e *Engine) firewallFailed(ic *interception, err error) {
	ic.fw, ic.v6 = nil, nil
	if ic.wfpBackoff == 0 {
		ic.wfpBackoff = minFirewallRetry
	} else {
		ic.wfpBackoff = min(2*ic.wfpBackoff, maxFirewallRetry)
	}
	ic.wfpRetry = e.now().Add(ic.wfpBackoff)
	e.log.Error("WFP session failed, DNS is not protected", "err", err, "retry", ic.wfpBackoff)
}

// retryFirewall retries a failed WFP session while interception runs.
func (e *Engine) retryFirewall(now time.Time) {
	if e.ic == nil || e.ic.fw != nil || now.Before(e.ic.wfpRetry) {
		return
	}
	e.openFirewall(e.ic)
}

// syncInterception follows source changes while interception runs: the
// IPv6 block rules (blockLUIDs) and the multicast routes on the primary
// source.
func (e *Engine) syncInterception() {
	if e.ic == nil {
		return
	}
	if e.ic.fw != nil {
		if luids := e.blockLUIDs(); !slices.Equal(luids, e.ic.v6) {
			switch err := e.setIPv6Block(e.ic.fw, luids); {
			case timedOut(err):
				e.firewallFailed(e.ic, err)
			case err != nil:
				e.log.Warn("updating the IPv6 block failed", "err", err)
			default:
				e.ic.v6 = luids
			}
		}
	}
	e.syncMulticast()
}

// syncMulticast keeps the multicast routes on the primary source (spec 6.9).
// A failed attempt (for example while Windows is still re-creating the rows
// of a reconnected adapter) is retried every mcastRetryAfter.
func (e *Engine) syncMulticast() {
	ic := e.ic
	if ic == nil {
		return
	}
	luid := e.primaryLUID()
	if luid == ic.mcast {
		return
	}
	now := e.now()
	if luid == ic.mcastFailed && now.Before(ic.mcastRetry) {
		return
	}
	if luid == 0 {
		ic.mcast = 0
		e.clearMulticast()
		return
	}
	if err := e.osCallErr(&e.calls.multicast, func() error { return e.sys.setMulticastRoutes(luid) }, nil); err != nil {
		ic.mcastFailed, ic.mcastRetry = luid, now.Add(mcastRetryAfter)
		e.log.Warn("multicast routes failed", "err", err, "retry", mcastRetryAfter)
		return
	}
	ic.mcast, ic.mcastFailed = luid, 0
}

// clearMulticast restores the multicast routes; a failure only warns. While
// a multicast call hangs it is skipped: tun.Cleanup at the next start clears
// them again.
func (e *Engine) clearMulticast() {
	if err := e.osCallErr(&e.calls.multicast, e.sys.clearMulticastRoutes, nil); err != nil {
		e.log.Warn("clearing multicast routes failed", "err", err)
	}
}

// primaryLUID is the LUID of the usable primary source, 0 when there is none.
func (e *Engine) primaryLUID() uint64 {
	e.liveMu.RLock()
	defer e.liveMu.RUnlock()
	for _, id := range e.order {
		if ls := e.live[id]; ls.primary && ls.usable {
			return ls.info.LUID
		}
	}
	return 0
}

// stopInterception switches interception off (spec 7 "Выключение").
func (e *Engine) stopInterception() {
	if e.ic == nil {
		return
	}
	ic := e.ic
	e.ic = nil
	e.downs = nil // the relay resets every flow anyway
	e.teardown(ic)
	e.log.Info("interception stopped")
}

// teardown undoes whatever part of ic exists, in the spec 7 order: capture
// routes, WFP, multicast routes, relay, stack, adapter, DNS cache. WFP is
// closed before the adapter, so a DNS block never outlives the TUN. An
// adapter or a WFP session still busy in a call given up by osCall is closed
// by that call when it returns.
func (e *Engine) teardown(ic *interception) {
	// The synthetic probe and the TUN heartbeats end here: the TUN loops stop
	// beating by design while the bounded waits below run, and a slow stop
	// must not look like a hang (exit code 2 makes SCM restart the service).
	e.wdTarget.Store(nil)
	for _, un := range ic.unbeat {
		un()
	}
	if ic.routes {
		if err := ic.dev.RemoveCaptureRoutes(); err != nil {
			e.log.Warn("removing capture routes failed", "err", err)
		}
	}
	if ic.fw != nil {
		if err := ic.fw.Close(); err != nil {
			e.log.Warn("closing the WFP session failed", "err", err)
		}
	}
	if ic.routes {
		e.clearMulticast()
	}
	if ic.relay != nil {
		ic.relay.Close()
	}
	if ic.icmp != nil {
		ic.icmp.Close()
	}
	if ic.stack != nil {
		ic.stack.Close()
	}
	if ic.cancel != nil {
		ic.cancel()
	}
	if ic.dev != nil && !ic.devLate {
		// Closing removes the device: Plug and Play work like creating it,
		// as slow at times. The adapter group is idle here (no adapter call
		// runs while a device is open, and devLate covers a stuck one); a
		// close given up after the limit finishes on its own and keeps the
		// group busy until then, so the next start waits for it.
		if err := e.osCallErr(&e.calls.adapter, ic.dev.Close, nil); err != nil {
			e.log.Warn("closing the adapter failed", "err", err)
		}
	}
	if ic.ran && !ic.exited {
		select {
		case <-ic.runErr:
			ic.exited = true
		case <-time.After(e.tune.stopWait):
			e.log.Warn("stack did not stop in time")
		}
	}
	if ic.dns != nil {
		// The server is dropped; close its idle DoH connection, which would
		// otherwise keep a socket on a source open until its idle timeout,
		// and every other upstream connection it still holds.
		ic.dns.FlushCache()
		e.upstream.reset(dialer.Link{})
	}
	if ic.dev != nil {
		e.flushDNS()
	}
}

// stackDone delivers the end of stack.Run of the running interception.
func (e *Engine) stackDone() <-chan error {
	if e.ic == nil || e.ic.exited {
		return nil
	}
	return e.ic.runErr
}

// stackFailed handles a stack that stopped while interception was on: the
// TUN failed. Interception stops and is retried after the error backoff.
func (e *Engine) stackFailed(err error) {
	if e.ic == nil {
		return
	}
	e.ic.exited = true
	if err == nil {
		err = errors.New("stack stopped")
	}
	err = &startError{"адаптер fespeed перестал работать", err, failRunning}
	e.log.Error("interception failed", "err", err)
	e.stopInterception()
	now := e.now()
	e.pause.fail(now, failRunning, errors.New(pauseDetail(err)))
	e.pause.set(model.PauseError, pauseDetail(err))
}

// linkAddrs returns the IPv4 addresses of the usable sources: a packet from
// the TUN with one of them as source is a routing loop (spec 7).
func (e *Engine) linkAddrs() []netip.Addr {
	e.liveMu.RLock()
	defer e.liveMu.RUnlock()
	var out []netip.Addr
	for _, id := range e.order {
		if ls := e.live[id]; ls.usable && ls.link.IPv4.IsValid() {
			out = append(out, ls.link.IPv4)
		}
	}
	return out
}

// tunBeats are the watchdog heartbeats of the TUN loops (spec 11). They are
// armed at the end of the start, together with the synthetic probe; until
// then a packet beats nothing.
type tunBeats struct {
	read, write atomic.Pointer[func()]
}

func beatOf(p *atomic.Pointer[func()]) {
	if f := p.Load(); f != nil {
		(*f)()
	}
}

// beatDevice sends a watchdog heartbeat for every packet read from and
// written to the TUN (spec 11). The synthetic DNS probe crosses the TUN every
// 2 s, so an idle machine still beats.
type beatDevice struct {
	tunDevice
	beats *tunBeats
}

func (d beatDevice) ReadPacket(buf []byte) (int, error) {
	n, err := d.tunDevice.ReadPacket(buf)
	beatOf(&d.beats.read)
	return n, err
}

func (d beatDevice) WritePacket(pkt []byte) error {
	err := d.tunDevice.WritePacket(pkt)
	beatOf(&d.beats.write)
	return err
}
