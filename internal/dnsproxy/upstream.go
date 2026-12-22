package dnsproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Public upstreams (spec 6.9).
var (
	yandexDNS    = netip.MustParseAddrPort("77.88.8.8:53")
	cloudflareIP = netip.MustParseAddrPort("1.1.1.1:443")
)

const (
	dohURL  = "https://cloudflare-dns.com/dns-query"
	dohHost = "cloudflare-dns.com"
	dnsMIME = "application/dns-message"

	dohDialTimeout = 5 * time.Second

	ednsSize   = 1232  // EDNS0 UDP payload size we advertise
	maxMsgSize = 65535 // largest DNS message
)

var (
	errNoDialer  = errors.New("dnsproxy: no dialer")
	errNoServers = errors.New("dnsproxy: no DNS servers")
	aLongTimeAgo = time.Unix(1, 0)
)

// attempt is one upstream exchange.
type attempt func(ctx context.Context) (*dns.Msg, error)

// newQuery builds the query sent upstream for q: a random ID, RD set, the
// name in lower case and, when edns is true, an EDNS0 record.
func newQuery(q dns.Question, edns bool) *dns.Msg {
	m := new(dns.Msg)
	m.Id = dns.Id()
	m.RecursionDesired = true
	m.Question = []dns.Question{{Name: dns.CanonicalName(q.Name), Qtype: q.Qtype, Qclass: q.Qclass}}
	if edns {
		m.SetEdns0(ednsSize, false)
	}
	return m
}

// resolveUpstream answers a public name from the cache or from one upstream
// exchange shared by every concurrent identical query. It returns nil
// (SERVFAIL) when every upstream failed, and an error only when ctx ends.
func (s *Server) resolveUpstream(ctx context.Context, q dns.Question) (*dns.Msg, error) {
	key := keyOf(q)
	if m, ok := s.cache.get(key, s.now()); ok {
		return m, nil
	}
	c := s.flight.start(key, func() *dns.Msg { return s.exchangeUpstream(key, q) })
	select {
	case <-c.done:
		if c.msg == nil {
			return nil, nil
		}
		return c.msg.Copy(), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// exchangeUpstream races UDP 77.88.8.8 against DoH at 1.1.1.1 through the
// best source, falls back to the best source's DHCP DNS servers and caches
// the result. It runs detached from any client so that a client giving up
// does not cancel the exchange other clients share.
func (s *Server) exchangeUpstream(key cacheKey, q dns.Question) *dns.Msg {
	if m, ok := s.cache.get(key, s.now()); ok { // filled while this call was starting
		return m
	}
	req := newQuery(q, true)
	ctx, cancel := context.WithTimeout(context.Background(), s.t.raceTimeout)
	m, err := gather(ctx, []attempt{
		func(ctx context.Context) (*dns.Msg, error) { return exchangeDNS(ctx, s.o.DialBest, yandexDNS, req) },
		func(ctx context.Context) (*dns.Msg, error) { return s.doh.exchange(ctx, req) },
	}, usable, 0)
	cancel()
	if err != nil {
		s.log.Debug("dnsproxy: public resolvers failed", "name", q.Name, "err", err)
		m, err = s.fallback(q)
	}
	if err != nil {
		s.log.Debug("dnsproxy: fallback resolvers failed", "name", q.Name, "err", err)
		return nil
	}
	s.cache.put(key, m, s.now())
	return m
}

// fallback asks every DHCP DNS server of the best source at once.
func (s *Server) fallback(q dns.Question) (*dns.Msg, error) {
	var servers []netip.AddrPort
	if s.o.BestDNS != nil {
		servers = dnsServers(s.o.BestDNS())
	}
	if len(servers) == 0 {
		return nil, errNoServers
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.t.fallbackTimeout)
	defer cancel()
	req := newQuery(q, false)
	attempts := make([]attempt, len(servers))
	for i, srv := range servers {
		attempts[i] = func(ctx context.Context) (*dns.Msg, error) {
			return exchangeDNS(ctx, s.o.DialBest, srv, req)
		}
	}
	return gather(ctx, attempts, usable, 0)
}

// usable reports whether m is a real answer: NOERROR or NXDOMAIN.
func usable(m *dns.Msg) bool {
	return m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError
}

// positive reports whether m answers with records.
func positive(m *dns.Msg) bool {
	return m.Rcode == dns.RcodeSuccess && len(m.Answer) > 0
}

// gather runs every attempt at once and returns the first reply for which
// final is true. Other usable replies are kept (NOERROR over NXDOMAIN) and the
// best of them is returned when every attempt has finished, when grace has
// passed since the first of them arrived, or when ctx ends. Replies with any
// other rcode count as failures.
func gather(ctx context.Context, attempts []attempt, final func(*dns.Msg) bool, grace time.Duration) (*dns.Msg, error) {
	if len(attempts) == 0 {
		return nil, errNoServers
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		m   *dns.Msg
		err error
	}
	results := make(chan result, len(attempts))
	for _, a := range attempts {
		go func() {
			m, err := a(ctx)
			results <- result{m, err}
		}()
	}

	var best *dns.Msg
	var graceTimer *time.Timer
	var graceC <-chan time.Time
	defer func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
	}()
	var lastErr error
	for pending := len(attempts); pending > 0; {
		select {
		case r := <-results:
			pending--
			switch {
			case r.err != nil:
				lastErr = r.err
			case final(r.m):
				return r.m, nil
			case usable(r.m):
				if best == nil || (best.Rcode != dns.RcodeSuccess && r.m.Rcode == dns.RcodeSuccess) {
					best = r.m
				}
				if graceTimer == nil {
					graceTimer = time.NewTimer(grace)
					graceC = graceTimer.C
				}
			default:
				lastErr = fmt.Errorf("dnsproxy: upstream answered %s", dns.RcodeToString[r.m.Rcode])
			}
		case <-graceC:
			return best, nil
		case <-ctx.Done():
			if best != nil {
				return best, nil
			}
			if lastErr != nil {
				return nil, fmt.Errorf("%w (%v)", ctx.Err(), lastErr)
			}
			return nil, ctx.Err()
		}
	}
	if best != nil {
		return best, nil
	}
	return nil, lastErr
}

// exchangeDNS sends req to server over UDP through dial. A truncated reply is
// retried over TCP; if that fails the truncated reply is returned.
func exchangeDNS(ctx context.Context, dial DialFunc, server netip.AddrPort, req *dns.Msg) (*dns.Msg, error) {
	r, err := exchangeConn(ctx, dial, "udp", server, req)
	if err != nil || !r.Truncated {
		return r, err
	}
	if full, err := exchangeConn(ctx, dial, "tcp", server, req); err == nil {
		return full, nil
	}
	return r, nil
}

// exchangeConn performs one exchange over a fresh connection. Over UDP it
// ignores replies that do not match the query (late or spoofed) and keeps
// waiting until ctx ends.
func exchangeConn(ctx context.Context, dial DialFunc, network string, server netip.AddrPort, req *dns.Msg) (*dns.Msg, error) {
	if dial == nil {
		return nil, errNoDialer
	}
	m := req.Copy()
	m.Id = dns.Id()
	wire, err := m.Pack()
	if err != nil {
		return nil, fmt.Errorf("dnsproxy: pack query: %w", err)
	}
	c, err := dial(ctx, network, server)
	if err != nil {
		return nil, fmt.Errorf("dnsproxy: dial %s %s: %w", network, server, err)
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(aLongTimeAgo) })
	defer stop()

	if network == "tcp" {
		wire = append(binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(wire)), uint16(len(wire))), wire...)
	}
	if _, err := c.Write(wire); err != nil {
		return nil, ctxErr(ctx, fmt.Errorf("dnsproxy: write %s %s: %w", network, server, err))
	}

	if network == "tcp" {
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return nil, ctxErr(ctx, fmt.Errorf("dnsproxy: read tcp %s: %w", server, err))
		}
		buf := make([]byte, binary.BigEndian.Uint16(hdr[:]))
		if _, err := io.ReadFull(c, buf); err != nil {
			return nil, ctxErr(ctx, fmt.Errorf("dnsproxy: read tcp %s: %w", server, err))
		}
		r := new(dns.Msg)
		if err := r.Unpack(buf); err != nil {
			return nil, fmt.Errorf("dnsproxy: bad reply from tcp %s: %w", server, err)
		}
		if !matches(m, r) {
			return nil, fmt.Errorf("dnsproxy: mismatched reply from tcp %s", server)
		}
		return r, nil
	}

	buf := make([]byte, maxMsgSize)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, ctxErr(ctx, fmt.Errorf("dnsproxy: read udp %s: %w", server, err))
		}
		r := new(dns.Msg)
		if r.Unpack(buf[:n]) == nil && matches(m, r) {
			return r, nil
		}
	}
}

// ctxErr prefers the context error, which says why a deadline fired.
func ctxErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("%w: %v", ctx.Err(), err)
	}
	return err
}

// matches reports whether r is the reply to q.
func matches(q, r *dns.Msg) bool {
	return r.Response && r.Id == q.Id && r.Opcode == q.Opcode &&
		len(r.Question) == 1 && sameQuestion(q.Question[0], r.Question[0])
}

func sameQuestion(a, b dns.Question) bool {
	return a.Qtype == b.Qtype && a.Qclass == b.Qclass && strings.EqualFold(a.Name, b.Name)
}

// dohClient sends DNS over HTTPS (RFC 8484) to cloudflare-dns.com, dialled to
// 1.1.1.1:443 through the best source, over HTTP/2.
type dohClient struct {
	tr     *http.Transport
	client *http.Client
}

func newDoHClient(dial DialFunc, roots *x509.CertPool) *dohClient {
	tr := &http.Transport{
		Proxy: nil, // never a system proxy: the request must leave through the source
		// The transport detaches dials from request cancellation so that a
		// lost race still leaves a warm connection; bound the dial here.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if dial == nil {
				return nil, errNoDialer
			}
			ctx, cancel := context.WithTimeout(ctx, dohDialTimeout)
			defer cancel()
			return dial(ctx, "tcp", cloudflareIP)
		},
		TLSClientConfig: &tls.Config{
			ServerName: dohHost,
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
		},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 3 * time.Second,
		IdleConnTimeout:     60 * time.Second,
		MaxIdleConnsPerHost: 1,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: 15 * time.Second, // find a dead source's connection
			PingTimeout:     5 * time.Second,
		},
	}
	return &dohClient{
		tr: tr,
		client: &http.Client{
			Transport:     tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (d *dohClient) exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	m := req.Copy()
	m.Id = 0 // RFC 8484 4.1
	wire, err := m.Pack()
	if err != nil {
		return nil, fmt.Errorf("dnsproxy: pack query: %w", err)
	}
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, dohURL, bytes.NewReader(wire))
	if err != nil {
		return nil, fmt.Errorf("dnsproxy: doh request: %w", err)
	}
	hr.Header.Set("Content-Type", dnsMIME)
	hr.Header.Set("Accept", dnsMIME)
	resp, err := d.client.Do(hr)
	if err != nil {
		d.failed(ctx)
		return nil, fmt.Errorf("dnsproxy: doh: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("dnsproxy: doh: status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMsgSize+1))
	if err != nil {
		d.failed(ctx)
		return nil, fmt.Errorf("dnsproxy: doh: read body: %w", err)
	}
	if len(body) > maxMsgSize {
		return nil, errors.New("dnsproxy: doh: reply too large")
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, fmt.Errorf("dnsproxy: doh: bad reply: %w", err)
	}
	if !r.Response || len(r.Question) != 1 || !sameQuestion(m.Question[0], r.Question[0]) {
		return nil, errors.New("dnsproxy: doh: mismatched reply")
	}
	return r, nil
}

// failed drops idle connections after a failure so that the next query dials
// again through the current best source. A cancelled ctx means the race was
// lost, not that the connection is bad.
func (d *dohClient) failed(ctx context.Context) {
	if !errors.Is(ctx.Err(), context.Canceled) {
		d.tr.CloseIdleConnections()
	}
}

func (d *dohClient) closeIdle() { d.tr.CloseIdleConnections() }

// flightGroup shares one upstream exchange among identical concurrent
// queries.
type flightGroup struct {
	mu    sync.Mutex
	calls map[cacheKey]*flightCall
}

type flightCall struct {
	done chan struct{}
	msg  *dns.Msg // read-only once done is closed; nil means failure
}

// start returns the running call for k or starts fn in a new goroutine.
func (g *flightGroup) start(k cacheKey, fn func() *dns.Msg) *flightCall {
	g.mu.Lock()
	defer g.mu.Unlock()
	if c, ok := g.calls[k]; ok {
		return c
	}
	if g.calls == nil {
		g.calls = make(map[cacheKey]*flightCall)
	}
	c := &flightCall{done: make(chan struct{})}
	g.calls[k] = c
	go func() {
		defer func() {
			g.mu.Lock()
			delete(g.calls, k)
			g.mu.Unlock()
			close(c.done)
		}()
		c.msg = fn()
	}()
	return c
}
