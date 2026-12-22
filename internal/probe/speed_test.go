package probe

import (
	"context"
	"crypto/x509"
	"errors"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/flopsy2iqq/fespeed/internal/dialer"
)

// stream is a speed file served by a test server: after delay it sends
// total bytes (0: without end) in chunks of chunk bytes, gap apart, flushing
// each. With stall it holds the response open after total bytes.
type stream struct {
	delay time.Duration
	chunk int
	gap   time.Duration
	total int64
	stall bool

	hits    atomic.Int32
	written atomic.Int64
	ended   chan error // per request: nil, or what ended the handler early

	mu          sync.Mutex
	first, last time.Time // when the first and the last chunk were flushed
	header      http.Header
	host        string
}

func newStream(delay time.Duration, chunk int, gap time.Duration, total int64) *stream {
	return &stream{delay: delay, chunk: chunk, gap: gap, total: total, ended: make(chan error, 8)}
}

func (s *stream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.hits.Add(1)
	s.mu.Lock()
	s.header, s.host = r.Header.Clone(), r.Host
	s.mu.Unlock()
	wait := func(d time.Duration) bool {
		select {
		case <-time.After(d):
			return true
		case <-r.Context().Done():
			s.ended <- r.Context().Err()
			return false
		}
	}
	if s.delay > 0 && !wait(s.delay) {
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	buf := make([]byte, s.chunk)
	for s.total == 0 || s.written.Load() < s.total {
		n := len(buf)
		if s.total > 0 {
			n = int(min(int64(n), s.total-s.written.Load()))
		}
		if _, err := w.Write(buf[:n]); err != nil {
			s.ended <- err
			return
		}
		if err := rc.Flush(); err != nil {
			s.ended <- err
			return
		}
		s.written.Add(int64(n))
		now := time.Now()
		s.mu.Lock()
		if s.first.IsZero() {
			s.first = now
		}
		s.last = now
		s.mu.Unlock()
		if s.gap > 0 && !wait(s.gap) {
			return
		}
	}
	if s.stall {
		<-r.Context().Done()
		s.ended <- r.Context().Err()
		return
	}
	s.ended <- nil
}

// serverRate is the rate the server sent at, from its first flushed chunk
// on.
func (s *stream) serverRate() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return float64(s.written.Load()-int64(s.chunk)) * 8 / s.last.Sub(s.first).Seconds()
}

// waitEnded returns how the handler of one request ended.
func (s *stream) waitEnded(t *testing.T) error {
	t.Helper()
	select {
	case err := <-s.ended:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("the speed handler did not end")
		return nil
	}
}

// installSpeed points MeasureDownload at urls verified by pool, with dials
// through the fake network (loopback only).
func installSpeed(t *testing.T, pool *x509.CertPool, urls ...string) *fakeNet {
	t.Helper()
	f := &fakeNet{answer: loopbackOnly}
	installFake(t, f)
	oldURLs, oldPool := SpeedURLs, speedRootCAs
	SpeedURLs, speedRootCAs = urls, pool
	t.Cleanup(func() { SpeedURLs, speedRootCAs = oldURLs, oldPool })
	return f
}

func installLookup(t *testing.T, fn func(ctx context.Context, l dialer.Link, host string) ([]netip.Addr, error)) {
	t.Helper()
	old := lookupNetIP
	lookupNetIP = fn
	t.Cleanup(func() { lookupNetIP = old })
}

func TestSpeedURLs(t *testing.T) {
	// mirror.yandex.ru no longer resolves (checked 2026-10-20); these were
	// checked with HEAD requests the same day (37, 15 and 15 MB).
	want := []string{
		"https://mirror.truenetwork.ru/ubuntu/ls-lR.gz",
		"https://mirror.truenetwork.ru/debian/ls-lR.gz",
		"https://deb.debian.org/debian/ls-lR.gz",
	}
	if !slices.Equal(SpeedURLs, want) {
		t.Fatalf("SpeedURLs = %v, want %v", SpeedURLs, want)
	}
}

// TestMeasureDownloadRate: the rate counts from the first body byte, so a
// slow connection setup (here a server that answers after 1 s) does not
// lower it. The download goes through the link, uncompressed.
func TestMeasureDownloadRate(t *testing.T) {
	st := newStream(time.Second, 32<<10, 10*time.Millisecond, 1<<20)
	srv := tlsServer(t, st.ServeHTTP)
	f := installSpeed(t, poolOf(srv), srv.URL+"/ubuntu/ls-lR.gz")

	got, err := MeasureDownload(context.Background(), testLink, 4<<20, 5*time.Second)
	if err != nil {
		t.Fatalf("MeasureDownload: %v", err)
	}
	if err := st.waitEnded(t); err != nil {
		t.Fatalf("server: %v", err)
	}
	want := st.serverRate()
	t.Logf("measured %.1f Mbit/s, server sent at %.1f Mbit/s", got/1e6, want/1e6)
	// With the second of setup counted the rate would be a quarter of this.
	if got < 0.7*want || got > 1.4*want {
		t.Errorf("rate %.4g, want about %.4g", got, want)
	}

	dials := f.get()
	if len(dials) != 1 || dials[0].dst != serverAddr(t, srv) || dials[0].link != testLink {
		t.Errorf("dials %+v, want one to %v through the link", dials, serverAddr(t, srv))
	}
	st.mu.Lock()
	enc := st.header.Get("Accept-Encoding")
	st.mu.Unlock()
	if enc != "" {
		t.Errorf("Accept-Encoding %q: the bytes on the wire must be counted, not a decompressed body", enc)
	}
}

// TestMeasureDownloadStopsAtMaxBytes: the download ends at maxBytes and the
// connection is closed early, so the server stops sending.
func TestMeasureDownloadStopsAtMaxBytes(t *testing.T) {
	st := newStream(0, 64<<10, 0, 0)
	srv := tlsServer(t, st.ServeHTTP)
	installSpeed(t, poolOf(srv), srv.URL+"/ubuntu/ls-lR.gz")

	got, err := MeasureDownload(context.Background(), testLink, 1<<20, 5*time.Second)
	if err != nil {
		t.Fatalf("MeasureDownload: %v", err)
	}
	if got <= 0 || math.IsInf(got, 0) || math.IsNaN(got) {
		t.Errorf("rate %v", got)
	}
	if err := st.waitEnded(t); err == nil {
		t.Error("the server finished an endless body: the client did not close it")
	}
	if n := st.written.Load(); n > 32<<20 {
		t.Errorf("server wrote %d bytes after a 1 MiB limit", n)
	}
}

// TestMeasureDownloadStopsAtMaxTime: the download ends maxTime after the
// first body byte, also when the server keeps sending.
func TestMeasureDownloadStopsAtMaxTime(t *testing.T) {
	st := newStream(0, 16<<10, 5*time.Millisecond, 0)
	srv := tlsServer(t, st.ServeHTTP)
	installSpeed(t, poolOf(srv), srv.URL+"/ubuntu/ls-lR.gz")

	start := time.Now()
	got, err := MeasureDownload(context.Background(), testLink, 64<<20, 400*time.Millisecond)
	took := time.Since(start)
	if err != nil {
		t.Fatalf("MeasureDownload: %v", err)
	}
	if took < 400*time.Millisecond || took > 2*time.Second {
		t.Errorf("took %v, want about 400 ms", took)
	}
	if got <= 0 {
		t.Errorf("rate %v", got)
	}
	if err := st.waitEnded(t); err == nil {
		t.Error("the server finished an endless body: the client did not close it")
	}
}

// TestMeasureDownloadStalledBodyEndsAtMaxTime: a body that stops arriving
// does not hold the measurement until the client timeout (maxTime + 5 s);
// what arrived until maxTime counts.
func TestMeasureDownloadStalledBodyEndsAtMaxTime(t *testing.T) {
	st := newStream(0, 64<<10, 2*time.Millisecond, 512<<10)
	st.stall = true
	srv := tlsServer(t, st.ServeHTTP)
	installSpeed(t, poolOf(srv), srv.URL+"/ubuntu/ls-lR.gz")

	start := time.Now()
	got, err := MeasureDownload(context.Background(), testLink, 4<<20, 400*time.Millisecond)
	took := time.Since(start)
	if err != nil {
		t.Fatalf("MeasureDownload: %v", err)
	}
	if took > 2*time.Second {
		t.Errorf("took %v, want about 400 ms", took)
	}
	if got <= 0 {
		t.Errorf("rate %v", got)
	}
	st.waitEnded(t)
}

// TestMeasureDownloadNeedsQuarterMebibyte: less than 256 KiB of body gives
// no result.
func TestMeasureDownloadNeedsQuarterMebibyte(t *testing.T) {
	for _, c := range []struct {
		total int64
		ok    bool
	}{
		{256<<10 - 1, false},
		{256 << 10, true},
		{64 << 10, false},
	} {
		t.Run(strconv.FormatInt(c.total, 10), func(t *testing.T) {
			st := newStream(0, 16<<10, 2*time.Millisecond, c.total)
			srv := tlsServer(t, st.ServeHTTP)
			installSpeed(t, poolOf(srv), srv.URL+"/ubuntu/ls-lR.gz")
			got, err := MeasureDownload(context.Background(), testLink, 4<<20, 5*time.Second)
			if c.ok && (err != nil || got <= 0) {
				t.Fatalf("got %v, %v; want a rate", got, err)
			}
			if !c.ok && err == nil {
				t.Fatalf("got %v without an error from %d bytes", got, c.total)
			}
		})
	}

	// A limit below 256 KiB can never give a result: nothing is fetched.
	f := installSpeed(t, nil, "https://127.0.0.1:1/ubuntu/ls-lR.gz")
	if _, err := MeasureDownload(context.Background(), testLink, 100<<10, 5*time.Second); err == nil {
		t.Error("a 100 KiB limit gave a result")
	}
	if n := len(f.get()); n != 0 {
		t.Errorf("%d dials for a measurement that cannot succeed", n)
	}
}

// TestMeasureDownloadFallsBackToNextURL: the URLs are tried in order until
// one gives a result.
func TestMeasureDownloadFallsBackToNextURL(t *testing.T) {
	var missing atomic.Int32
	notFound := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		missing.Add(1)
		http.NotFound(w, r)
	})
	st := newStream(0, 32<<10, time.Millisecond, 512<<10)
	good := tlsServer(t, st.ServeHTTP)
	f := installSpeed(t, poolOf(notFound, good),
		"https://192.0.2.7/ubuntu/ls-lR.gz", // no route through the link
		notFound.URL+"/ubuntu/ls-lR.gz",
		good.URL+"/debian/ls-lR.gz")

	got, err := MeasureDownload(context.Background(), testLink, 4<<20, 5*time.Second)
	if err != nil || got <= 0 {
		t.Fatalf("got %v, %v; want the third URL's rate", got, err)
	}
	if missing.Load() != 1 || st.hits.Load() != 1 {
		t.Errorf("hits: 404 server %d, good server %d; want 1 each", missing.Load(), st.hits.Load())
	}
	var dsts []netip.AddrPort
	for _, d := range f.get() {
		dsts = append(dsts, d.dst)
	}
	want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.7:443"), serverAddr(t, notFound), serverAddr(t, good)}
	if !slices.Equal(dsts, want) {
		t.Errorf("dials %v, want %v", dsts, want)
	}

	// Every URL failing is an error.
	installSpeed(t, poolOf(notFound), notFound.URL+"/a", "https://192.0.2.7/b")
	if got, err := MeasureDownload(context.Background(), testLink, 4<<20, 5*time.Second); err == nil {
		t.Errorf("got %v without an error when every URL fails", got)
	}
}

// TestMeasureDownloadVerifiesCertificates: the server certificate must
// chain to a trusted root.
func TestMeasureDownloadVerifiesCertificates(t *testing.T) {
	st := newStream(0, 32<<10, 0, 512<<10)
	srv := tlsServer(t, st.ServeHTTP)
	// Every httptest server has the same certificate, so a pool without
	// it stands for a wrong root.
	for name, pool := range map[string]*x509.CertPool{"system roots": nil, "no matching root": x509.NewCertPool()} {
		installSpeed(t, pool, srv.URL+"/ubuntu/ls-lR.gz")
		if got, err := MeasureDownload(context.Background(), testLink, 4<<20, 5*time.Second); err == nil {
			t.Errorf("%s: got %v from an untrusted server", name, got)
		}
	}
	if n := st.hits.Load(); n != 0 {
		t.Errorf("the untrusted server got %d requests", n)
	}
}

// TestMeasureDownloadResolvesHostName: a host name is resolved to IPv4
// addresses, tried in order through the link; TLS checks the name.
func TestMeasureDownloadResolvesHostName(t *testing.T) {
	st := newStream(0, 32<<10, time.Millisecond, 512<<10)
	srv := tlsServer(t, st.ServeHTTP)
	port := serverAddr(t, srv).Port()
	// The httptest certificate is valid for example.com.
	f := installSpeed(t, poolOf(srv), "https://example.com:"+strconv.Itoa(int(port))+"/ubuntu/ls-lR.gz")
	var lookups []string
	installLookup(t, func(_ context.Context, l dialer.Link, host string) ([]netip.Addr, error) {
		if l != testLink {
			t.Errorf("lookup through %+v, want the measured link", l)
		}
		lookups = append(lookups, host)
		return []netip.Addr{netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("::ffff:127.0.0.1")}, nil
	})

	got, err := MeasureDownload(context.Background(), testLink, 4<<20, 5*time.Second)
	if err != nil || got <= 0 {
		t.Fatalf("got %v, %v; want a rate", got, err)
	}
	if !slices.Equal(lookups, []string{"example.com"}) {
		t.Errorf("lookups %v, want one lookup of example.com", lookups)
	}
	var dsts []netip.AddrPort
	for _, d := range f.get() {
		dsts = append(dsts, d.dst)
		if d.link != testLink {
			t.Errorf("dial through %+v, want the link", d.link)
		}
	}
	want := []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("192.0.2.9"), port), netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)}
	if !slices.Equal(dsts, want) {
		t.Errorf("dials %v, want %v", dsts, want)
	}
	st.mu.Lock()
	host := st.host
	st.mu.Unlock()
	if want := net.JoinHostPort("example.com", strconv.Itoa(int(port))); host != want {
		t.Errorf("Host %q, want %q", host, want)
	}

	// A failed lookup fails the URL.
	installLookup(t, func(context.Context, dialer.Link, string) ([]netip.Addr, error) {
		return nil, errors.New("no such host")
	})
	if got, err := MeasureDownload(context.Background(), testLink, 4<<20, 5*time.Second); err == nil {
		t.Errorf("got %v without an error after a failed lookup", got)
	}
}

// fakeDNS is a UDP DNS server on loopback that answers A queries from its
// table and records the names asked.
type fakeDNS struct {
	pc    net.PacketConn
	table map[string]netip.Addr // fully qualified name -> address

	mu    sync.Mutex
	asked []string
}

func newFakeDNS(t *testing.T, table map[string]netip.Addr) *fakeDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDNS{pc: pc, table: table}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := new(dns.Msg)
			if q.Unpack(buf[:n]) != nil || len(q.Question) != 1 {
				continue
			}
			name := q.Question[0].Name
			d.mu.Lock()
			d.asked = append(d.asked, name)
			d.mu.Unlock()
			r := new(dns.Msg)
			r.SetReply(q)
			r.RecursionAvailable = true
			if a, ok := d.table[name]; ok && q.Question[0].Qtype == dns.TypeA {
				r.Answer = append(r.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   a.AsSlice(),
				})
			} else if !ok {
				r.Rcode = dns.RcodeNameError
			}
			if out, err := r.Pack(); err == nil {
				pc.WriteTo(out, from)
			}
		}
	}()
	t.Cleanup(func() {
		pc.Close()
		<-done
	})
	return d
}

func (d *fakeDNS) addr() netip.AddrPort { return d.pc.LocalAddr().(*net.UDPAddr).AddrPort() }

func (d *fakeDNS) names() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.asked)
}

// TestSpeedHostResolvedThroughTheLink: the speed host is looked up at Yandex
// DNS (77.88.8.8:53, the public upstream of spec 6.9) through a socket bound
// to the measured link, never through the system resolver. That one follows
// the default route: into fespeed's own TUN while interception runs (which
// is just starting when the first source comes Up), or out through another
// source.
func TestSpeedHostResolvedThroughTheLink(t *testing.T) {
	if speedDNS != netip.MustParseAddrPort("77.88.8.8:53") {
		t.Errorf("speedDNS = %v, want 77.88.8.8:53", speedDNS)
	}
	srv := newFakeDNS(t, map[string]netip.Addr{"speed.fespeed.test.": netip.MustParseAddr("192.0.2.80")})
	oldDNS, oldUDP := speedDNS, dialUDP
	t.Cleanup(func() { speedDNS, dialUDP = oldDNS, oldUDP })
	speedDNS = netip.MustParseAddrPort("192.0.2.53:53")
	var mu sync.Mutex
	var dials []dialRec
	dialUDP = func(ctx context.Context, l dialer.Link, dst netip.AddrPort) (net.Conn, error) {
		mu.Lock()
		dials = append(dials, dialRec{link: l, dst: dst})
		mu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, "udp4", srv.addr().String())
	}
	installFake(t, &fakeNet{}) // TCP to the resolver fails

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	got, err := lookupNetIP(ctx, testLink, "speed.fespeed.test")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if want := []netip.Addr{netip.MustParseAddr("192.0.2.80")}; !slices.Equal(got, want) {
		t.Errorf("addresses %v, want %v", got, want)
	}
	if names := srv.names(); len(names) == 0 || names[0] != "speed.fespeed.test." {
		t.Errorf("the resolver was asked %v, want speed.fespeed.test.", names)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(dials) == 0 {
		t.Fatal("no DNS socket through the link")
	}
	for _, d := range dials {
		if d.link != testLink || d.dst != speedDNS {
			t.Errorf("DNS dial %+v, want %v through the measured link", d, speedDNS)
		}
	}
}

// TestMeasureDownloadCancelled: cancelling ctx ends the measurement at once
// and tries no further URL.
func TestMeasureDownloadCancelled(t *testing.T) {
	slow := newStream(10*time.Second, 32<<10, 0, 512<<10)
	slowSrv := tlsServer(t, slow.ServeHTTP)
	next := newStream(0, 32<<10, 0, 512<<10)
	nextSrv := tlsServer(t, next.ServeHTTP)
	installSpeed(t, poolOf(slowSrv, nextSrv), slowSrv.URL+"/ubuntu/ls-lR.gz", nextSrv.URL+"/debian/ls-lR.gz")

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	_, err := MeasureDownload(ctx, testLink, 4<<20, 5*time.Second)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v, want context.Canceled", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("took %v after the cancel", took)
	}
	if n := next.hits.Load(); n != 0 {
		t.Errorf("the next URL got %d requests after the cancel", n)
	}
}

// slowReader yields chunk bytes every gap, like a very slow source.
type slowReader struct {
	chunk int
	gap   time.Duration
}

func (r *slowReader) Read(p []byte) (int, error) {
	time.Sleep(r.gap)
	return copy(p, make([]byte, min(r.chunk, len(p)))), nil
}

// TestReadRateSlowSourceStillMeasures: when maxTime runs out before 256 KiB
// arrived, 64 KiB is enough for a result (a 0.4 Mbit/s source).
func TestReadRateSlowSourceStillMeasures(t *testing.T) {
	_, stop := context.WithCancel(context.Background())
	bps, err := readRate(&slowReader{chunk: 8 << 10, gap: 10 * time.Millisecond}, 4<<20, 200*time.Millisecond, stop)
	if err != nil {
		t.Fatalf("readRate: %v", err)
	}
	if bps <= 0 {
		t.Fatalf("rate %v, want > 0", bps)
	}
}

// TestReadRateTooLittleEvenWhenSlow: under 64 KiB is no result.
func TestReadRateTooLittleEvenWhenSlow(t *testing.T) {
	_, stop := context.WithCancel(context.Background())
	if _, err := readRate(&slowReader{chunk: 1 << 10, gap: 20 * time.Millisecond}, 4<<20, 200*time.Millisecond, stop); err == nil {
		t.Fatal("readRate accepted about 10 KiB")
	}
}
