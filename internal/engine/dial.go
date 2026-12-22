package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/flopsy2iqq/fespeed/internal/classify"
	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

// errNoSource is returned by the DNS dial helpers when no source can carry
// the connection.
var errNoSource = errors.New("engine: no usable source")

// watchdogQueryTimeout bounds one synthetic DNS probe (spec 11).
const watchdogQueryTimeout = 2 * time.Second

// bestSource is the source for the DNS proxy's public resolvers: S when it is
// Up, else the first Up source, else the first Limited one (config order).
func (e *Engine) bestSource() (liveSource, bool) {
	s := e.bal.Sensitive()
	e.liveMu.RLock()
	defer e.liveMu.RUnlock()
	if ls, ok := e.live[s]; ok && ls.usable && ls.m.State() == model.StateUp {
		return ls, true
	}
	for _, want := range []model.LinkState{model.StateUp, model.StateLimited} {
		for _, id := range e.order {
			if ls := e.live[id]; ls.usable && ls.m.State() == want {
				return ls, true
			}
		}
	}
	return liveSource{}, false
}

// primarySource is the source for local names (spec 6.9): the primary source
// whenever Windows can use it, whatever its internet health, else the best
// source.
func (e *Engine) primarySource() (liveSource, bool) {
	e.liveMu.RLock()
	for _, id := range e.order {
		if ls := e.live[id]; ls.primary && ls.usable {
			e.liveMu.RUnlock()
			return ls, true
		}
	}
	e.liveMu.RUnlock()
	return e.bestSource()
}

// localPrimary is the source of local destinations, with the rule
// balancer.Choose applies to ClassLocal (spec 6.1): the usable primary while
// its health is Up or Limited. Unlike primarySource it refuses a primary that
// is Down or probing.
func (e *Engine) localPrimary() (liveSource, bool) {
	e.liveMu.RLock()
	defer e.liveMu.RUnlock()
	for _, id := range e.order {
		if ls := e.live[id]; ls.primary && ls.usable {
			if st := ls.m.State(); st == model.StateUp || st == model.StateLimited {
				return ls, true
			}
		}
	}
	return liveSource{}, false
}

// dialBest is dnsproxy.Options.DialBest. Its connections are tracked, so a
// change of the best source closes them (syncDNSUpstream).
func (e *Engine) dialBest(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
	gen := e.upstream.generation()
	c, l, err := e.dialThrough(ctx, e.bestSource, network, addr)
	if err != nil {
		return nil, err
	}
	return e.upstream.add(gen, l, c)
}

// dialPrimary is dnsproxy.Options.DialPrimary. Its connections carry one
// exchange each and are not tracked.
func (e *Engine) dialPrimary(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
	c, _, err := e.dialThrough(ctx, e.primarySource, network, addr)
	return c, err
}

func (e *Engine) dialThrough(ctx context.Context, pick func() (liveSource, bool), network string, addr netip.AddrPort) (net.Conn, dialer.Link, error) {
	ls, ok := pick()
	if !ok {
		return nil, dialer.Link{}, errNoSource
	}
	var c net.Conn
	var err error
	switch network {
	case "tcp":
		c, err = e.sys.dialTCP(ctx, ls.link, addr)
	case "udp":
		c, err = e.sys.dialUDP(ctx, ls.link, addr)
	default:
		return nil, dialer.Link{}, fmt.Errorf("engine: unsupported network %q", network)
	}
	if err != nil {
		return nil, dialer.Link{}, err
	}
	return c, ls.link, nil
}

// errSourceChanged refuses a DNS upstream connection whose dial finished
// after the best source moved to another link.
var errSourceChanged = errors.New("engine: the best source changed during the dial")

// upstreamConns tracks the connections the DNS proxy dials through the best
// source. The DoH client keeps one pooled HTTP/2 connection and picks the
// source only when it dials, so without this every query would keep going
// out through the source it was first dialled through, even after that
// source was removed or went Down. reset closes the connections through any
// other link than the new best one: closing the socket fails the HTTP/2
// connection at once, also with requests in flight, and the transport drops
// it from its pool. A dial that started before a reset and finished after it
// through another link is refused, because the transport detaches its dials
// and would pool it.
type upstreamConns struct {
	mu    sync.Mutex
	gen   uint64      // incremented by every reset
	best  dialer.Link // the best source of the last reset
	conns map[*upstreamConn]struct{}
}

// upstreamConn is a tracked connection; Close forgets it.
type upstreamConn struct {
	net.Conn
	link  dialer.Link
	owner *upstreamConns
}

func (c *upstreamConn) Close() error {
	c.owner.forget(c)
	return c.Conn.Close()
}

func (u *upstreamConns) generation() uint64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.gen
}

// add tracks c, dialled through l after generation gen was read. When a
// reset to another link happened meanwhile, c is closed and refused.
func (u *upstreamConns) add(gen uint64, l dialer.Link, c net.Conn) (net.Conn, error) {
	u.mu.Lock()
	if u.gen != gen && l != u.best {
		u.mu.Unlock()
		_ = c.Close()
		return nil, errSourceChanged
	}
	tc := &upstreamConn{Conn: c, link: l, owner: u}
	if u.conns == nil {
		u.conns = make(map[*upstreamConn]struct{})
	}
	u.conns[tc] = struct{}{}
	u.mu.Unlock()
	return tc, nil
}

func (u *upstreamConns) forget(c *upstreamConn) {
	u.mu.Lock()
	delete(u.conns, c)
	u.mu.Unlock()
}

// current returns the best source of the last reset.
func (u *upstreamConns) current() dialer.Link {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.best
}

// reset makes best the current best source and closes every tracked
// connection through another link; the zero Link closes them all.
func (u *upstreamConns) reset(best dialer.Link) {
	u.mu.Lock()
	u.gen++
	u.best = best
	var stale []*upstreamConn
	for c := range u.conns {
		if c.link != best {
			stale = append(stale, c)
			delete(u.conns, c)
		}
	}
	u.mu.Unlock()
	for _, c := range stale {
		_ = c.Conn.Close()
	}
}

// syncDNSUpstream makes the DNS proxy follow its best source (spec 6.9): when
// that changed (a removal, a Down reported by Windows or found by probes, a
// new S, a new address), the upstream connections through the old one are
// closed, so the next query dials through the new one. The answer cache is
// kept. Without interception nothing may stay open.
func (e *Engine) syncDNSUpstream() {
	var best dialer.Link
	if e.ic != nil {
		if ls, ok := e.bestSource(); ok {
			best = ls.link
		}
	}
	if best == e.upstream.current() {
		return
	}
	if e.ic != nil {
		e.log.Debug("DNS upstream follows the best source", "id", best.ID, "ipv4", best.IPv4)
	}
	e.upstream.reset(best)
}

// primaryDNS returns the DHCP DNS servers of the source local names go to.
func (e *Engine) primaryDNS() []netip.Addr {
	ls, ok := e.primarySource()
	if !ok {
		return nil
	}
	return slices.Clone(ls.info.DNS)
}

// bestDNS returns the DHCP DNS servers of the best source.
func (e *Engine) bestDNS() []netip.Addr {
	ls, ok := e.bestSource()
	if !ok {
		return nil
	}
	return slices.Clone(ls.info.DNS)
}

// localSuffixes returns the connection-specific DNS suffixes of the usable
// sources.
func (e *Engine) localSuffixes() []string {
	e.liveMu.RLock()
	defer e.liveMu.RUnlock()
	var out []string
	for _, id := range e.order {
		ls := e.live[id]
		if ls.usable && ls.info.DNSSuffix != "" && !slices.Contains(out, ls.info.DNSSuffix) {
			out = append(out, ls.info.DNSSuffix)
		}
	}
	return out
}

// icmpSource is the ICMP proxy's source chooser. Spec 6.11 picks the source
// as for a sensitive flow, and classification puts local destinations first
// (spec 6.1): a private address (classify.IsLocalDest) that is not on-link
// sits behind the primary source, so ping and tracert go from the primary
// while it is Up or Limited, as the balancer places ReasonLocal TCP and UDP.
// Any other destination, or a local one while the primary is Down or
// probing, goes from S, else from the best source.
func (e *Engine) icmpSource(dst netip.Addr) (netip.Addr, bool) {
	if classify.IsLocalDest(dst) {
		if ls, ok := e.localPrimary(); ok {
			return ls.link.IPv4, true
		}
	}
	s := e.bal.Sensitive()
	if l, ok := e.sourceLink(s); ok && s != "" {
		return l.IPv4, true
	}
	ls, ok := e.bestSource()
	if !ok {
		return netip.Addr{}, false
	}
	return ls.link.IPv4, true
}

// watchdogProbe is the synthetic probe of spec 11: while interception runs,
// the watchdog name must resolve through the TUN DNS server. Without
// interception there is nothing to probe.
func (e *Engine) watchdogProbe(ctx context.Context) error {
	target := e.wdTarget.Load()
	if target == nil {
		return nil
	}
	return e.sys.watchdogQuery(ctx, *target)
}

// queryWatchdogName sends an A query for model.WatchdogDNSName to server over
// UDP through the normal Windows route (into the TUN) and checks the answer.
func queryWatchdogName(ctx context.Context, server netip.AddrPort) error {
	ctx, cancel := context.WithTimeout(ctx, watchdogQueryTimeout)
	defer cancel()
	var q dns.Msg
	q.SetQuestion(dns.Fqdn(model.WatchdogDNSName), dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		return fmt.Errorf("engine: watchdog query: %w", err)
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", server.String())
	if err != nil {
		return fmt.Errorf("engine: watchdog query: %w", err)
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if _, err := c.Write(wire); err != nil {
		return fmt.Errorf("engine: watchdog query: %w", err)
	}
	buf := make([]byte, 1232)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return fmt.Errorf("engine: watchdog query: %w", err)
		}
		var r dns.Msg
		if r.Unpack(buf[:n]) != nil || r.Id != q.Id {
			continue // not our answer
		}
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0 {
			return fmt.Errorf("engine: watchdog query: rcode %s, %d answers", dns.RcodeToString[r.Rcode], len(r.Answer))
		}
		return nil
	}
}
