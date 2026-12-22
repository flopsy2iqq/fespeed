// Package dnsproxy is the DNS server inside the TUN (spec 6.9). It answers
// the watchdog name locally, returns empty AAAA answers, sends local names to
// the DNS servers of the primary source and everything else to public
// resolvers through the best live source, with a shared answer cache.
package dnsproxy

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// DialFunc opens a connection to addr through one source. network is "udp"
// or "tcp".
type DialFunc func(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error)

// Options configures a Server. Every field may be nil.
type Options struct {
	DialBest      DialFunc            // through the best live source
	DialPrimary   DialFunc            // through the primary source (local names)
	PrimaryDNS    func() []netip.Addr // DHCP DNS of the primary source
	BestDNS       func() []netip.Addr // DHCP DNS of the best source (fallback)
	LocalSuffixes func() []string     // DHCP connection-specific suffixes
	// OnAnswer receives the A records of every answer served (from upstream,
	// cache or local servers): the question name in lower case without the
	// trailing dot, the addresses and the smallest TTL among them. It is
	// called synchronously and must not block.
	OnAnswer func(name string, ips []netip.Addr, ttl time.Duration)
	Now      func() time.Time
	Log      *slog.Logger
}

// tuning holds the timings of a Server. Tests shorten them.
type tuning struct {
	rootCAs         *x509.CertPool // DoH trust roots; nil means the system roots
	raceTimeout     time.Duration  // UDP 77.88.8.8 and DoH race
	fallbackTimeout time.Duration  // BestDNS servers after the race failed
	localTimeout    time.Duration  // PrimaryDNS servers for local names
	localGrace      time.Duration  // wait for a positive local answer after a negative one
	idleTimeout     time.Duration  // ServeUDP and ServeTCP
}

func defaultTuning() tuning {
	return tuning{
		raceTimeout:     3 * time.Second,
		fallbackTimeout: 2 * time.Second,
		localTimeout:    2 * time.Second,
		localGrace:      250 * time.Millisecond,
		idleTimeout:     30 * time.Second,
	}
}

const (
	maxInflight  = 128              // concurrent queries per ServeUDP/ServeTCP connection
	writeTimeout = 10 * time.Second // ServeTCP reply write
	// udpQuerySize is the ServeUDP read buffer. Real queries are a few hundred
	// bytes; the buffer lives as long as the connection (30 s idle), and the
	// Windows DNS client opens a new 4-tuple, hence a new ServeUDP, for every
	// query, so a 64 KiB buffer would pin megabytes for nothing.
	udpQuerySize = dns.DefaultMsgSize
)

var (
	watchdogName = dns.CanonicalName(model.WatchdogDNSName)
	watchdogIP   = net.IPv4(192, 0, 2, 1).To4()
	errNotQuery  = errors.New("dnsproxy: message is not a query")
)

// Server answers DNS queries. It is safe for concurrent use.
type Server struct {
	o      Options
	t      tuning
	log    *slog.Logger
	now    func() time.Time
	cache  *cache
	flight flightGroup
	doh    *dohClient
}

// New returns a Server configured by o.
func New(o Options) *Server { return newServer(o, defaultTuning()) }

func newServer(o Options, t tuning) *Server {
	s := &Server{o: o, t: t, log: o.Log, now: o.Now, cache: newCache(maxCacheEntries)}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.doh = newDoHClient(o.DialBest, t.rootCAs)
	return s
}

// Handle answers one wire-format query:
//   - model.WatchdogDNSName A -> 192.0.2.1 TTL 0, locally;
//   - AAAA -> NOERROR with no answers (keep the question);
//   - local names (single label, *.lan, *.home.arpa, LocalSuffixes, names
//     under 10.in-addr.arpa, 16-31.172.in-addr.arpa, 168.192.in-addr.arpa,
//     254.169.in-addr.arpa) -> PrimaryDNS servers over UDP through
//     DialPrimary (2 s), else SERVFAIL;
//   - everything else: cache (key name+type+class; TTL = min answer TTL
//     clamped 30 s..1 h; negative answers 30 s; at most 10000 entries) else
//     race UDP 77.88.8.8:53 and DoH https://cloudflare-dns.com/dns-query
//     (1.1.1.1:443, HTTP/2) through DialBest; the first NOERROR/NXDOMAIN
//     wins; when both fail within 3 s, BestDNS servers through DialBest;
//     else SERVFAIL. Identical concurrent queries share one exchange.
//
// HTTPS/SVCB answers lose their ipv6hint key; A answers feed OnAnswer. The
// reply is not truncated (use it for TCP). Handle returns an error, and no
// reply, for input that is not a query or when ctx ends first.
func (s *Server) Handle(ctx context.Context, query []byte) ([]byte, error) {
	return s.handle(ctx, query, false)
}

func (s *Server) handle(ctx context.Context, wire []byte, udp bool) ([]byte, error) {
	q := new(dns.Msg)
	if err := q.Unpack(wire); err != nil {
		return formErr(wire, err)
	}
	if q.Response {
		return nil, errNotQuery
	}
	var r *dns.Msg
	switch {
	case q.Opcode != dns.OpcodeQuery:
		r = &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNotImplemented}}
	case len(q.Question) != 1:
		r = &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeFormatError}}
	default:
		var err error
		if r, err = s.answer(ctx, q.Question[0]); err != nil {
			return nil, fmt.Errorf("dnsproxy: %s: %w", q.Question[0].Name, err)
		}
	}
	return finish(q, r, udp)
}

// answer resolves one question. A nil message means SERVFAIL; an error means
// ctx ended.
func (s *Server) answer(ctx context.Context, q dns.Question) (*dns.Msg, error) {
	name := dns.CanonicalName(q.Name)
	if name == watchdogName {
		m := new(dns.Msg)
		if q.Qtype == dns.TypeA && q.Qclass == dns.ClassINET {
			m.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0},
				A:   watchdogIP,
			}}
		}
		return m, nil
	}
	if q.Qtype == dns.TypeAAAA {
		return new(dns.Msg), nil
	}
	var m *dns.Msg
	var err error
	if isLocalName(name, s.localSuffixes()) {
		m, err = s.resolveLocal(ctx, q)
	} else {
		m, err = s.resolveUpstream(ctx, q)
	}
	if m != nil {
		s.report(name, m)
	}
	return m, err
}

// report passes the A records of m to OnAnswer.
func (s *Server) report(name string, m *dns.Msg) {
	if s.o.OnAnswer == nil || m.Rcode != dns.RcodeSuccess {
		return
	}
	var ips []netip.Addr
	var ttl uint32
	for _, rr := range m.Answer {
		a, ok := rr.(*dns.A)
		if !ok || a.Hdr.Class != dns.ClassINET {
			continue
		}
		ip, ok := netip.AddrFromSlice(a.A)
		if !ok {
			continue
		}
		if len(ips) == 0 || a.Hdr.Ttl < ttl {
			ttl = a.Hdr.Ttl
		}
		ips = append(ips, ip.Unmap())
	}
	if len(ips) > 0 {
		s.o.OnAnswer(strings.TrimSuffix(name, "."), ips, time.Duration(ttl)*time.Second)
	}
}

// formErr answers an undecodable query with FORMERR when its header is
// readable and is a query.
func formErr(wire []byte, cause error) ([]byte, error) {
	if len(wire) < 12 {
		return nil, fmt.Errorf("dnsproxy: bad query: %w", cause)
	}
	flags := binary.BigEndian.Uint16(wire[2:])
	if flags&(1<<15) != 0 {
		return nil, errNotQuery
	}
	m := new(dns.Msg)
	m.Id = binary.BigEndian.Uint16(wire)
	m.Response = true
	m.Opcode = int(flags>>11) & 0xF
	m.RecursionDesired = flags&(1<<8) != 0
	m.RecursionAvailable = true
	m.Rcode = dns.RcodeFormatError
	return m.Pack()
}

// finish turns r (owned by the caller, nil for SERVFAIL) into the wire reply
// to q. Over UDP the reply is truncated to the client's buffer size.
func finish(q, r *dns.Msg, udp bool) ([]byte, error) {
	if r == nil {
		r = &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: dns.RcodeServerFailure}}
	}
	r.Id = q.Id
	r.Response = true
	r.Opcode = q.Opcode
	r.Authoritative = false
	r.RecursionDesired = q.RecursionDesired
	r.RecursionAvailable = true
	r.CheckingDisabled = q.CheckingDisabled
	r.Zero = false
	r.Question = nil
	if len(q.Question) > 0 {
		r.Question = []dns.Question{q.Question[0]}
	}
	for _, section := range [][]dns.RR{r.Answer, r.Ns, r.Extra} {
		stripIPv6Hints(section)
	}

	r.Extra = slices.DeleteFunc(r.Extra, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeOPT })
	opt := q.IsEdns0()
	do := opt != nil && opt.Do()
	r.AuthenticatedData = r.AuthenticatedData && (q.AuthenticatedData || do)
	size := dns.MaxMsgSize
	if opt != nil {
		r.SetEdns0(ednsSize, do)
		if udp {
			size = max(int(opt.UDPSize()), dns.MinMsgSize)
		}
	} else {
		if r.Rcode > 0xF {
			r.Rcode = dns.RcodeServerFailure
		}
		if udp {
			size = dns.MinMsgSize
		}
	}
	r.Truncate(size)
	out, err := r.Pack()
	if err != nil {
		return nil, fmt.Errorf("dnsproxy: pack reply: %w", err)
	}
	return out, nil
}

// stripIPv6Hints removes the ipv6hint key from HTTPS and SVCB records:
// fespeed carries IPv4 only (spec 6.10).
func stripIPv6Hints(rrs []dns.RR) {
	for _, rr := range rrs {
		switch rr := rr.(type) {
		case *dns.HTTPS:
			rr.Value = withoutIPv6Hint(rr.Value)
		case *dns.SVCB:
			rr.Value = withoutIPv6Hint(rr.Value)
		}
	}
}

// withoutIPv6Hint returns kvs without the ipv6hint key. A "mandatory" key
// that lists ipv6hint loses that entry too (and disappears when it lists
// nothing else): a record whose mandatory key is missing is malformed and
// clients must ignore all of it (RFC 9460 section 8). kvs is not modified.
func withoutIPv6Hint(kvs []dns.SVCBKeyValue) []dns.SVCBKeyValue {
	isV6 := func(k dns.SVCBKey) bool { return k == dns.SVCB_IPV6HINT }
	out := make([]dns.SVCBKeyValue, 0, len(kvs))
	for _, kv := range kvs {
		if isV6(kv.Key()) {
			continue
		}
		if m, ok := kv.(*dns.SVCBMandatory); ok && slices.ContainsFunc(m.Code, isV6) {
			if code := slices.DeleteFunc(slices.Clone(m.Code), isV6); len(code) > 0 {
				out = append(out, &dns.SVCBMandatory{Code: code})
			}
			continue
		}
		out = append(out, kv)
	}
	return out
}

// ServeUDP reads datagram queries from c and answers each one concurrently on
// c. It returns after 30 s without a query, when ctx ends or when c fails,
// and closes c before returning.
func (s *Server) ServeUDP(ctx context.Context, c net.Conn) {
	var wg sync.WaitGroup
	defer func() {
		wg.Wait()
		_ = c.Close()
	}()
	stop := context.AfterFunc(ctx, func() { _ = c.SetReadDeadline(aLongTimeAgo) })
	defer stop()

	sem := make(chan struct{}, maxInflight)
	buf := make([]byte, udpQuerySize)
	for {
		if err := c.SetReadDeadline(time.Now().Add(s.t.idleTimeout)); err != nil || ctx.Err() != nil {
			return
		}
		n, err := c.Read(buf)
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
		default:
			continue // overloaded: drop, the client retries
		}
		query := slices.Clone(buf[:n])
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			out, err := s.handle(ctx, query, true)
			if err != nil {
				return
			}
			_, _ = c.Write(out)
		}()
	}
}

// ServeTCP reads queries with 2-byte length framing from c and answers each
// one concurrently on c, in any order. It returns after 30 s without a query,
// when ctx ends or when the client closes, and closes c before returning;
// answers already in progress are still sent unless ctx ended.
func (s *Server) ServeTCP(ctx context.Context, c net.Conn) {
	var wg sync.WaitGroup
	defer func() {
		wg.Wait()
		_ = c.Close()
	}()
	stop := context.AfterFunc(ctx, func() {
		_ = c.SetReadDeadline(aLongTimeAgo)
		_ = c.SetWriteDeadline(aLongTimeAgo)
	})
	defer stop()

	var wmu sync.Mutex
	sem := make(chan struct{}, maxInflight)
	var hdr [2]byte
	for {
		if err := c.SetReadDeadline(time.Now().Add(s.t.idleTimeout)); err != nil || ctx.Err() != nil {
			return
		}
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(hdr[:]))
		if _, err := io.ReadFull(c, query); err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			out, err := s.handle(ctx, query, false)
			if err != nil {
				return
			}
			frame := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(out)), uint16(len(out)))
			frame = append(frame, out...)
			wmu.Lock()
			defer wmu.Unlock()
			if ctx.Err() == nil {
				_ = c.SetWriteDeadline(time.Now().Add(writeTimeout))
			}
			_, _ = c.Write(frame)
		}()
	}
}

// FlushCache drops every cached answer and the idle DoH connection, so the
// next queries go out through the current best source.
func (s *Server) FlushCache() {
	s.cache.flush()
	s.doh.closeIdle()
}
