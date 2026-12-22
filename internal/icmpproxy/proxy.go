// Package icmpproxy answers the apps' ping and tracert (spec 6.11): every ICMP
// echo request that reaches the TUN is sent again by Windows through the
// source chosen for its destination, and the outcome is turned into an echo
// reply or a time exceeded message injected back towards the app.
package icmpproxy

import (
	"log/slog"
	"net/netip"
	"sync"
	"time"
)

const (
	maxInFlight = 64              // concurrent echo requests
	echoTimeout = 2 * time.Second // per request

	// IP_STATUS codes returned by IcmpSendEcho2Ex.
	ipSuccess           = 0
	ipStatusBase        = 11000
	ipReqTimedOut       = 11010
	ipTTLExpiredTransit = 11013
	ipGeneralFailure    = 11050
)

// echoResult is the outcome of one system echo request.
type echoResult struct {
	status uint32     // IP_STATUS code
	from   netip.Addr // the replying node: the destination, or the hop where TTL ran out
	ttl    uint8      // TTL of the received reply, 0 when unknown
}

// echoFunc sends one echo request from src to dst and waits for the outcome.
type echoFunc func(src, dst netip.Addr, ttl uint8, payload []byte, timeout time.Duration) (echoResult, error)

// Proxy forwards ICMP echo requests through the sources. It is safe for
// concurrent use.
type Proxy struct {
	write   func(pkt []byte) error
	source  func(dst netip.Addr) (netip.Addr, bool)
	send    echoFunc // nil when the system ICMP handle could not be opened
	release func()   // frees what send uses; called once after Close and the last worker
	spawn   func(func())
	log     *slog.Logger

	mu       sync.Mutex
	inFlight int
	closed   bool
	released bool
}

func newProxy(write func([]byte) error, source func(netip.Addr) (netip.Addr, bool), send echoFunc, release func(), log *slog.Logger) *Proxy {
	if log == nil {
		log = slog.Default()
	}
	return &Proxy{
		write:   write,
		source:  source,
		send:    send,
		release: release,
		spawn:   func(f func()) { go f() },
		log:     log,
	}
}

// Handle takes a copy of an IPv4 ICMP echo request and returns at once. The
// request is dropped when it is malformed, after Close, or when 64 requests
// are already in flight.
func (p *Proxy) Handle(pkt []byte) {
	r, err := parse(pkt)
	if err != nil {
		p.log.Debug("icmpproxy: drop request", "err", err)
		return
	}
	p.mu.Lock()
	if p.closed || p.send == nil || p.inFlight >= maxInFlight {
		p.mu.Unlock()
		p.log.Debug("icmpproxy: drop request", "dst", r.dst(), "reason", "busy, closed or no ICMP handle")
		return
	}
	p.inFlight++
	p.mu.Unlock()

	r.pkt = append([]byte(nil), r.pkt...)
	p.spawn(func() { p.work(r) })
}

// work runs one request through the system and injects the answer.
func (p *Proxy) work(r parsedEcho) {
	defer p.finish()
	if p.isClosed() {
		return // closed before this worker ran: no source lookup, no ping
	}
	dst := r.dst()
	src, ok := p.source(dst)
	if src = src.Unmap(); !ok || !src.Is4() {
		return
	}
	res, err := p.send(src, dst, r.ttl(), r.payload(), echoTimeout)
	if err != nil {
		p.log.Debug("icmpproxy: echo failed", "src", src, "dst", dst, "err", err)
		return
	}
	var out []byte
	switch {
	case res.status == ipSuccess:
		out, err = BuildEchoReply(r.pkt)
	case res.status == ipTTLExpiredTransit && res.from.IsValid():
		out, err = BuildTimeExceeded(r.pkt, res.from)
	default:
		return
	}
	if err != nil {
		p.log.Debug("icmpproxy: build answer", "dst", dst, "err", err)
		return
	}
	if res.ttl != 0 {
		setTTL(out, res.ttl)
	}
	p.emit(out)
}

// emit writes an answer unless the proxy is closed; holding the lock while
// writing guarantees that nothing is written once Close has returned.
func (p *Proxy) emit(pkt []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	if err := p.write(pkt); err != nil {
		p.log.Debug("icmpproxy: write answer", "err", err)
	}
}

func (p *Proxy) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

func (p *Proxy) finish() {
	p.mu.Lock()
	p.inFlight--
	release := p.takeReleaseLocked()
	p.mu.Unlock()
	if release != nil {
		release()
	}
}

// Close stops accepting requests and suppresses answers still in flight. It
// does not wait for them: the system ICMP handle is closed by the last one.
func (p *Proxy) Close() {
	p.mu.Lock()
	p.closed = true
	release := p.takeReleaseLocked()
	p.mu.Unlock()
	if release != nil {
		release()
	}
}

// takeReleaseLocked returns the release function exactly once, when the proxy
// is closed and idle. Caller holds p.mu.
func (p *Proxy) takeReleaseLocked() func() {
	if !p.closed || p.inFlight > 0 || p.released {
		return nil
	}
	p.released = true
	return p.release
}
