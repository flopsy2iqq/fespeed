package dnsproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Addresses the server dials; the fake network maps them to test listeners.
var (
	addrYandex  = netip.MustParseAddrPort("77.88.8.8:53")
	addrDoH     = netip.MustParseAddrPort("1.1.1.1:443")
	bestServer  = netip.MustParseAddr("192.0.2.53")
	primaryDNS1 = netip.MustParseAddr("192.168.3.1")
	primaryDNS2 = netip.MustParseAddr("8.8.8.8")
)

// fakeNet is a DialFunc backend: it maps the addresses the server dials to
// local test listeners and records every dial.
type fakeNet struct {
	mu     sync.Mutex
	routes map[string]string // "udp 77.88.8.8:53" -> "127.0.0.1:port"
	dials  []string
}

func newFakeNet() *fakeNet { return &fakeNet{routes: map[string]string{}} }

func (f *fakeNet) route(network string, from netip.AddrPort, to string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[network+" "+from.String()] = to
}

func (f *fakeNet) dial(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
	key := network + " " + addr.String()
	f.mu.Lock()
	f.dials = append(f.dials, key)
	to, ok := f.routes[key]
	f.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("fake: no route to %s", key)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, to)
}

func (f *fakeNet) count(network string, addr netip.AddrPort) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, d := range f.dials {
		if d == network+" "+addr.String() {
			n++
		}
	}
	return n
}

func (f *fakeNet) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.dials)
}

// fakeClock is a manually advanced clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// handler builds the reply of a test DNS server; nil means "do not answer".
type handler func(q *dns.Msg) *dns.Msg

func reply(q *dns.Msg, rcode int, rrs ...dns.RR) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(q, rcode)
	m.RecursionAvailable = true
	m.Answer = rrs
	return m
}

func rrA(name, ip string, ttl uint32) *dns.A {
	return &dns.A{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   net.ParseIP(ip).To4(),
	}
}

// answerA answers every query with one A record.
func answerA(ip string, ttl uint32) handler {
	return func(q *dns.Msg) *dns.Msg {
		return reply(q, dns.RcodeSuccess, rrA(q.Question[0].Name, ip, ttl))
	}
}

func answerRcode(rcode int) handler {
	return func(q *dns.Msg) *dns.Msg {
		m := reply(q, rcode)
		if rcode == dns.RcodeNameError {
			m.Ns = []dns.RR{&dns.SOA{
				Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 900},
				Ns:  "ns.example.", Mbox: "admin.example.", Serial: 1, Refresh: 1, Retry: 1, Expire: 1, Minttl: 60,
			}}
		}
		return m
	}
}

func silent(*dns.Msg) *dns.Msg { return nil }

func delayed(d time.Duration, h handler) handler {
	return func(q *dns.Msg) *dns.Msg {
		time.Sleep(d)
		return h(q)
	}
}

// responder is a DNS server on 127.0.0.1 built with miekg/dns.
type responder struct {
	addr    string
	queries atomic.Int32
}

func startResponder(t *testing.T, network string, h handler) *responder {
	t.Helper()
	r := &responder{}
	started := make(chan struct{})
	srv := &dns.Server{
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			r.queries.Add(1)
			if m := h(q); m != nil {
				_ = w.WriteMsg(m)
			}
		}),
		NotifyStartedFunc: func() { close(started) },
	}
	switch network {
	case "udp":
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv.PacketConn = pc
		r.addr = pc.LocalAddr().String()
	case "tcp":
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv.Listener = ln
		r.addr = ln.Addr().String()
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return r
}

// dohServer is an HTTPS server with a certificate for cloudflare-dns.com.
type dohServer struct {
	srv     *httptest.Server
	queries atomic.Int32

	mu       sync.Mutex
	requests []dohRequest
}

type dohRequest struct {
	method, path, contentType, accept, sni string
	protoMajor                             int
}

func startDoH(t *testing.T, h handler) (*dohServer, *x509.CertPool) {
	t.Helper()
	cert, pool := testCert(t, "cloudflare-dns.com")
	d := &dohServer{}
	stop := make(chan struct{})
	d.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.queries.Add(1)
		d.mu.Lock()
		d.requests = append(d.requests, dohRequest{
			method: r.Method, path: r.URL.Path, contentType: r.Header.Get("Content-Type"),
			accept: r.Header.Get("Accept"), sni: r.TLS.ServerName, protoMajor: r.ProtoMajor,
		})
		d.mu.Unlock()
		body, err := io.ReadAll(r.Body)
		var q dns.Msg
		if err == nil {
			err = q.Unpack(body)
		}
		if err != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		m := h(&q)
		if m == nil {
			select {
			case <-r.Context().Done():
			case <-stop:
			}
			return
		}
		wire, err := m.Pack()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	d.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	d.srv.EnableHTTP2 = true
	// Handshakes cut short when a test ends are expected; keep the log quiet.
	d.srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	d.srv.StartTLS()
	t.Cleanup(func() {
		close(stop)
		d.srv.CloseClientConnections()
		d.srv.Close()
	})
	return d, pool
}

func (d *dohServer) addr() string { return d.srv.Listener.Addr().String() }

func (d *dohServer) lastRequest() dohRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.requests) == 0 {
		return dohRequest{}
	}
	return d.requests[len(d.requests)-1]
}

// testCert returns a self-signed certificate for host and a pool trusting it.
func testCert(t *testing.T, host string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		DNSNames:              []string{host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// envConfig describes the upstream world of a test. A nil handler means the
// server is unreachable (dialing it fails at once).
type envConfig struct {
	udp      handler // 77.88.8.8 over UDP
	tcp      handler // 77.88.8.8 over TCP
	doh      handler // DoH at 1.1.1.1
	best     handler // BestDNS server 192.0.2.53 (always listed)
	primary  handler // PrimaryDNS server 192.168.3.1 (always listed)
	primary2 handler // PrimaryDNS server 8.8.8.8 (listed only when set)
	suffixes []string
	tune     func(*tuning)
}

type answerRec struct {
	name string
	ips  []netip.Addr
	ttl  time.Duration
}

type env struct {
	t       *testing.T
	best    *fakeNet // DialBest
	primary *fakeNet // DialPrimary
	clock   *fakeClock
	s       *Server

	udp, tcp, bestR, primR, primR2 *responder
	doh                            *dohServer

	mu      sync.Mutex
	answers []answerRec
}

func testTuning() tuning {
	return tuning{
		raceTimeout:     400 * time.Millisecond,
		fallbackTimeout: 400 * time.Millisecond,
		localTimeout:    400 * time.Millisecond,
		localGrace:      100 * time.Millisecond,
		idleTimeout:     30 * time.Second,
	}
}

func newEnv(t *testing.T, cfg envConfig) *env {
	t.Helper()
	e := &env{t: t, best: newFakeNet(), primary: newFakeNet(), clock: newFakeClock()}
	tu := testTuning()
	if cfg.udp != nil {
		e.udp = startResponder(t, "udp", cfg.udp)
		e.best.route("udp", addrYandex, e.udp.addr)
	}
	if cfg.tcp != nil {
		e.tcp = startResponder(t, "tcp", cfg.tcp)
		e.best.route("tcp", addrYandex, e.tcp.addr)
	}
	if cfg.doh != nil {
		var pool *x509.CertPool
		e.doh, pool = startDoH(t, cfg.doh)
		e.best.route("tcp", addrDoH, e.doh.addr())
		tu.rootCAs = pool
	}
	if cfg.best != nil {
		e.bestR = startResponder(t, "udp", cfg.best)
		e.best.route("udp", netip.AddrPortFrom(bestServer, 53), e.bestR.addr)
	}
	if cfg.primary != nil {
		e.primR = startResponder(t, "udp", cfg.primary)
		e.primary.route("udp", netip.AddrPortFrom(primaryDNS1, 53), e.primR.addr)
	}
	if cfg.primary2 != nil {
		e.primR2 = startResponder(t, "udp", cfg.primary2)
		e.primary.route("udp", netip.AddrPortFrom(primaryDNS2, 53), e.primR2.addr)
	}
	if cfg.tune != nil {
		cfg.tune(&tu)
	}
	o := Options{
		DialBest:    e.best.dial,
		DialPrimary: e.primary.dial,
		PrimaryDNS: func() []netip.Addr {
			if cfg.primary2 != nil {
				return []netip.Addr{primaryDNS1, primaryDNS2}
			}
			return []netip.Addr{primaryDNS1}
		},
		BestDNS:       func() []netip.Addr { return []netip.Addr{bestServer} },
		LocalSuffixes: func() []string { return cfg.suffixes },
		OnAnswer: func(name string, ips []netip.Addr, ttl time.Duration) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.answers = append(e.answers, answerRec{name: name, ips: slices.Clone(ips), ttl: ttl})
		},
		Now: e.clock.Now,
	}
	e.s = newServer(o, tu)
	return e
}

func (e *env) onAnswers() []answerRec {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.answers)
}

// query builds a wire-format query with a random ID.
func query(t *testing.T, name string, qtype uint16) (*dns.Msg, []byte) {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(name, qtype)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return q, wire
}

// ask sends one query through Handle and checks the reply header.
func (e *env) ask(name string, qtype uint16) *dns.Msg {
	e.t.Helper()
	q, wire := query(e.t, name, qtype)
	return e.exchange(q, wire)
}

func (e *env) exchange(q *dns.Msg, wire []byte) *dns.Msg {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := e.s.Handle(ctx, wire)
	if err != nil {
		e.t.Fatalf("Handle(%s): %v", q.Question[0].Name, err)
	}
	m := new(dns.Msg)
	if err := m.Unpack(out); err != nil {
		e.t.Fatalf("unpack reply: %v", err)
	}
	checkReplyHeader(e.t, q, m)
	return m
}

func checkReplyHeader(t *testing.T, q, m *dns.Msg) {
	t.Helper()
	if m.Id != q.Id {
		t.Errorf("reply ID = %#x, want %#x", m.Id, q.Id)
	}
	if !m.Response {
		t.Error("reply QR bit not set")
	}
	if len(m.Question) != 1 || m.Question[0] != q.Question[0] {
		t.Errorf("reply question = %v, want %v", m.Question, q.Question)
	}
}

// aIPs returns the A addresses of the answer section.
func aIPs(m *dns.Msg) []string {
	var out []string
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			out = append(out, a.A.String())
		}
	}
	return out
}

func wantA(t *testing.T, m *dns.Msg, ips ...string) {
	t.Helper()
	if m.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[m.Rcode])
	}
	if got := aIPs(m); !slices.Equal(got, ips) {
		t.Fatalf("A records = %v, want %v", got, ips)
	}
}

func wantRcode(t *testing.T, m *dns.Msg, rcode int) {
	t.Helper()
	if m.Rcode != rcode {
		t.Fatalf("rcode = %s, want %s", dns.RcodeToString[m.Rcode], dns.RcodeToString[rcode])
	}
}
