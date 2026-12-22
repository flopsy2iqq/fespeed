package probe

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// loopbackOnly dials loopback targets for real and fails everything else.
func loopbackOnly(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	if !dst.Addr().IsLoopback() {
		return nil, errors.New("no route")
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp4", dst.String())
}

func tlsServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	// Rejected handshakes are expected in these tests; keep them out of the output.
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func serverAddr(t *testing.T, s *httptest.Server) netip.AddrPort {
	t.Helper()
	return s.Listener.Addr().(*net.TCPAddr).AddrPort()
}

func traceHandler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/trace" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	}
}

func resolveHandler(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/resolve" || r.URL.Query().Get("name") != "example.com" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		fmt.Fprint(w, `{"Status":0}`)
	}
}

// runHTTPS runs p until n HTTPS results arrived.
func runHTTPS(t *testing.T, p *Prober, results chan HTTPSResult, n int) []HTTPSResult {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		p.Run(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	var got []HTTPSResult
	timeout := time.After(10 * time.Second)
	for len(got) < n {
		select {
		case r := <-results:
			got = append(got, r)
		case <-timeout:
			t.Fatalf("got %d HTTPS results, want %d", len(got), n)
		}
	}
	return got
}

func httpsProber(t *testing.T, checks []httpsCheck, pool *x509.CertPool) (*Prober, chan HTTPSResult) {
	t.Helper()
	results := make(chan HTTPSResult, 16)
	p := newTestProber(nil, func(r HTTPSResult) { results <- r })
	p.roundEvery = time.Hour
	p.httpsEvery = 40 * time.Millisecond
	p.httpsTimeout = 2 * time.Second
	p.httpsChecks = checks
	p.rootCAs = pool
	return p, results
}

func poolOf(servers ...*httptest.Server) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, s := range servers {
		pool.AddCert(s.Certificate())
	}
	return pool
}

func TestDefaultHTTPSChecks(t *testing.T) {
	if len(defaultHTTPSChecks) != 2 {
		t.Fatalf("checks = %d, want 2", len(defaultHTTPSChecks))
	}
	trace, resolve := defaultHTTPSChecks[0], defaultHTTPSChecks[1]
	if trace.url != "https://1.1.1.1/cdn-cgi/trace" {
		t.Errorf("trace url = %q", trace.url)
	}
	if resolve.url != "https://8.8.8.8/resolve?name=example.com" {
		t.Errorf("resolve url = %q", resolve.url)
	}
	for _, tt := range []struct {
		c      httpsCheck
		status int
		body   string
		want   bool
	}{
		{trace, 200, "fl=1\ncolo=DME\n", true},
		{trace, 200, "<html>captive portal</html>", false},
		{trace, 500, "colo=DME", false},
		{resolve, 200, "", true},
		{resolve, 204, "", false},
		{resolve, 403, "", false},
	} {
		if got := tt.c.ok(tt.status, []byte(tt.body)); got != tt.want {
			t.Errorf("%s ok(%d, %q) = %v, want %v", tt.c.url, tt.status, tt.body, got, tt.want)
		}
	}
}

func TestHTTPSChecksAlternate(t *testing.T) {
	trace := tlsServer(t, traceHandler("fl=1\nh=1.1.1.1\ncolo=DME\n"))
	resolve := tlsServer(t, resolveHandler(200))
	f := &fakeNet{answer: loopbackOnly}
	installFake(t, f)
	p, results := httpsProber(t, []httpsCheck{
		{url: trace.URL + "/cdn-cgi/trace", ok: defaultHTTPSChecks[0].ok},
		{url: resolve.URL + "/resolve?name=example.com", ok: defaultHTTPSChecks[1].ok},
	}, poolOf(trace, resolve))
	start := time.Now()
	got := runHTTPS(t, p, results, 4)
	for i, r := range got {
		if !r.OK {
			t.Errorf("result %d not OK", i)
		}
		if r.Link != testLink.ID {
			t.Errorf("result %d link %s", i, r.Link)
		}
		if r.At.Before(start.Add(-time.Second)) || r.At.After(time.Now()) {
			t.Errorf("result %d At %v", i, r.At)
		}
	}
	var dsts []netip.AddrPort
	for _, c := range f.get() {
		if c.dst.Addr().IsLoopback() {
			dsts = append(dsts, c.dst)
			if c.link != testLink {
				t.Errorf("HTTPS dial through %+v, want the prober link", c.link)
			}
		}
	}
	want := []netip.AddrPort{serverAddr(t, trace), serverAddr(t, resolve), serverAddr(t, trace), serverAddr(t, resolve)}
	if len(dsts) < 4 || !equalAddrs(dsts[:4], want) {
		t.Errorf("HTTPS dials = %v, want alternating %v", dsts, want)
	}
}

func TestHTTPSCheckFailures(t *testing.T) {
	good := tlsServer(t, traceHandler("colo=DME"))
	noColo := tlsServer(t, traceHandler("hello"))
	status500 := tlsServer(t, resolveHandler(500))
	// A captive portal redirects; the page it redirects to would pass the
	// body rule, so only not following redirects makes this check fail.
	redirect := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/portal" {
			fmt.Fprint(w, "colo=DME")
			return
		}
		http.Redirect(w, r, "/portal", http.StatusFound)
	})
	release := make(chan struct{})
	hang := tlsServer(t, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	t.Cleanup(func() { close(release) })

	tests := []struct {
		name    string
		url     string
		ok      func(int, []byte) bool
		pool    *x509.CertPool
		timeout time.Duration
	}{
		{"body without colo", noColo.URL + "/cdn-cgi/trace", defaultHTTPSChecks[0].ok, poolOf(noColo), 2 * time.Second},
		{"bad status", status500.URL + "/resolve?name=example.com", defaultHTTPSChecks[1].ok, poolOf(status500), 2 * time.Second},
		{"redirect", redirect.URL + "/cdn-cgi/trace", defaultHTTPSChecks[0].ok, poolOf(redirect), 2 * time.Second},
		{"untrusted certificate", good.URL + "/cdn-cgi/trace", defaultHTTPSChecks[0].ok, nil, 2 * time.Second},
		{"no route", "https://192.0.2.7/cdn-cgi/trace", defaultHTTPSChecks[0].ok, poolOf(good), 2 * time.Second},
		{"timeout", hang.URL + "/cdn-cgi/trace", defaultHTTPSChecks[0].ok, poolOf(hang), 150 * time.Millisecond},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			installFake(t, &fakeNet{answer: loopbackOnly})
			p, results := httpsProber(t, []httpsCheck{{url: tt.url, ok: tt.ok}}, tt.pool)
			p.httpsEvery = time.Hour
			p.httpsTimeout = tt.timeout
			start := time.Now()
			r := runHTTPS(t, p, results, 1)[0]
			if r.OK {
				t.Error("check passed, want failure")
			}
			if d := time.Since(start); d > tt.timeout+time.Second {
				t.Errorf("check took %v", d)
			}
		})
	}

	t.Run("trusted server passes", func(t *testing.T) {
		installFake(t, &fakeNet{answer: loopbackOnly})
		p, results := httpsProber(t, []httpsCheck{{url: good.URL + "/cdn-cgi/trace", ok: defaultHTTPSChecks[0].ok}}, poolOf(good))
		if r := runHTTPS(t, p, results, 1)[0]; !r.OK {
			t.Error("check failed against a trusted server")
		}
	})
}
