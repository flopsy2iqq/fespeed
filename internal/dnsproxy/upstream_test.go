package dnsproxy

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestRaceUDPWins(t *testing.T) {
	e := newEnv(t, envConfig{
		udp: answerA("203.0.113.1", 300),
		doh: delayed(300*time.Millisecond, answerA("203.0.113.2", 300)),
	})
	wantA(t, e.ask("example.com.", dns.TypeA), "203.0.113.1")
	if n := e.best.count("udp", netip.AddrPortFrom(bestServer, 53)); n != 0 {
		t.Errorf("BestDNS dialled %d times although the race was won", n)
	}
	if n := e.doh.queries.Load(); n > 1 {
		t.Errorf("DoH queries = %d, want at most 1", n)
	}
}

func TestRaceDoHWins(t *testing.T) {
	e := newEnv(t, envConfig{
		udp: silent,
		doh: answerA("203.0.113.2", 300),
	})
	wantA(t, e.ask("example.com.", dns.TypeA), "203.0.113.2")

	r := e.doh.lastRequest()
	if r.method != "POST" || r.path != "/dns-query" || r.contentType != "application/dns-message" ||
		r.accept != "application/dns-message" || r.sni != "cloudflare-dns.com" || r.protoMajor != 2 {
		t.Errorf("DoH request = %+v", r)
	}
	if n := e.best.count("tcp", addrDoH); n != 1 {
		t.Errorf("DoH dials to 1.1.1.1:443 = %d, want 1", n)
	}

	// The HTTP/2 connection is reused for the next query.
	wantA(t, e.ask("other.example.", dns.TypeA), "203.0.113.2")
	if n := e.best.count("tcp", addrDoH); n != 1 {
		t.Errorf("DoH dials after second query = %d, want 1", n)
	}
}

func TestRaceFailedLegDoesNotWin(t *testing.T) {
	e := newEnv(t, envConfig{
		udp: answerRcode(dns.RcodeServerFailure),
		doh: delayed(100*time.Millisecond, answerA("203.0.113.2", 300)),
	})
	wantA(t, e.ask("example.com.", dns.TypeA), "203.0.113.2")

	e = newEnv(t, envConfig{
		udp: answerRcode(dns.RcodeRefused),
		doh: delayed(100*time.Millisecond, answerRcode(dns.RcodeNameError)),
	})
	wantRcode(t, e.ask("missing.example.", dns.TypeA), dns.RcodeNameError)
}

func TestRaceNXDOMAINWins(t *testing.T) {
	e := newEnv(t, envConfig{
		udp: answerRcode(dns.RcodeNameError),
		doh: delayed(300*time.Millisecond, answerA("203.0.113.2", 300)),
	})
	m := e.ask("missing.example.", dns.TypeA)
	wantRcode(t, m, dns.RcodeNameError)
	if len(m.Ns) != 1 {
		t.Errorf("NXDOMAIN authority = %v, want the SOA", m.Ns)
	}
}

func TestBothUpstreamsDownUseBestDNS(t *testing.T) {
	e := newEnv(t, envConfig{best: answerA("203.0.113.3", 300)})
	start := time.Now()
	wantA(t, e.ask("example.com.", dns.TypeA), "203.0.113.3")
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Errorf("fallback took %v although both upstreams failed at once", d)
	}
	if u, d := e.best.count("udp", addrYandex), e.best.count("tcp", addrDoH); u != 1 || d == 0 {
		t.Errorf("dials: udp 77.88.8.8 %d, doh %d; want both upstreams tried first", u, d)
	}
}

func TestBothUpstreamsTimeOutUseBestDNS(t *testing.T) {
	e := newEnv(t, envConfig{udp: silent, doh: silent, best: answerA("203.0.113.3", 300)})
	start := time.Now()
	wantA(t, e.ask("example.com.", dns.TypeA), "203.0.113.3")
	if d := time.Since(start); d < 350*time.Millisecond {
		t.Errorf("fallback after %v, before the 400ms race timeout", d)
	}
}

func TestAllUpstreamsDownServfail(t *testing.T) {
	e := newEnv(t, envConfig{udp: silent, best: silent})
	start := time.Now()
	wantRcode(t, e.ask("example.com.", dns.TypeA), dns.RcodeServerFailure)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("SERVFAIL after %v", d)
	}

	// Without any dialer at all the answer is SERVFAIL too.
	s := New(Options{})
	q, wire := query(t, "example.com.", dns.TypeA)
	out, err := s.Handle(context.Background(), wire)
	if err != nil {
		t.Fatal(err)
	}
	var m dns.Msg
	if err := m.Unpack(out); err != nil {
		t.Fatal(err)
	}
	checkReplyHeader(t, q, &m)
	wantRcode(t, &m, dns.RcodeServerFailure)
}

func TestBestDNSServfailIsServfail(t *testing.T) {
	e := newEnv(t, envConfig{best: answerRcode(dns.RcodeRefused)})
	wantRcode(t, e.ask("example.com.", dns.TypeA), dns.RcodeServerFailure)
}

func TestSingleflight(t *testing.T) {
	e := newEnv(t, envConfig{
		udp: delayed(200*time.Millisecond, answerA("203.0.113.1", 300)),
		doh: delayed(250*time.Millisecond, answerA("203.0.113.1", 300)),
	})
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			q, wire := query(t, "Example.COM.", dns.TypeA)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			out, err := e.s.Handle(ctx, wire)
			if err != nil {
				t.Error(err)
				return
			}
			var m dns.Msg
			if err := m.Unpack(out); err != nil {
				t.Error(err)
				return
			}
			if m.Id != q.Id || len(m.Answer) != 1 {
				t.Errorf("bad shared reply: %v", &m)
			}
		})
	}
	wg.Wait()
	if n := e.udp.queries.Load(); n != 1 {
		t.Errorf("UDP upstream queries = %d, want 1", n)
	}
	if n := e.doh.queries.Load(); n > 1 {
		t.Errorf("DoH upstream queries = %d, want at most 1", n)
	}
}

func TestSingleflightCallerCancel(t *testing.T) {
	// A caller that gives up does not cancel the shared exchange.
	e := newEnv(t, envConfig{udp: delayed(200*time.Millisecond, answerA("203.0.113.1", 300))})
	_, wire := query(t, "example.com.", dns.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := e.s.Handle(ctx, wire); err == nil {
		t.Fatal("Handle with an expired ctx: want error")
	}
	wantA(t, e.ask("example.com.", dns.TypeA), "203.0.113.1")
	if n := e.udp.queries.Load(); n != 1 {
		t.Errorf("UDP upstream queries = %d, want 1 (shared)", n)
	}
}

func TestTruncatedUDPRetriesOverTCP(t *testing.T) {
	tc := func(q *dns.Msg) *dns.Msg {
		m := reply(q, dns.RcodeSuccess)
		m.Truncated = true
		return m
	}
	e := newEnv(t, envConfig{udp: tc, tcp: manyA(100)})
	m := e.ask("big.example.", dns.TypeA)
	if len(m.Answer) != 100 || m.Truncated {
		t.Fatalf("answers = %d TC=%v, want 100 from TCP", len(m.Answer), m.Truncated)
	}
	if n := e.tcp.queries.Load(); n != 1 {
		t.Errorf("TCP queries = %d, want 1", n)
	}
}

func TestUpstreamReplyMismatchIgnored(t *testing.T) {
	// A reply for another question (spoofed or late) is not accepted.
	wrong := func(q *dns.Msg) *dns.Msg {
		m := reply(q, dns.RcodeSuccess, rrA("evil.example.", "198.51.100.66", 300))
		m.Question[0].Name = "evil.example."
		return m
	}
	e := newEnv(t, envConfig{udp: wrong, best: answerA("203.0.113.3", 300)})
	wantA(t, e.ask("example.com.", dns.TypeA), "203.0.113.3")
}

func TestUpstreamQueryShape(t *testing.T) {
	var mu sync.Mutex
	var seen *dns.Msg
	rec := func(q *dns.Msg) *dns.Msg {
		mu.Lock()
		seen = q.Copy()
		mu.Unlock()
		return answerA("203.0.113.1", 300)(q)
	}
	e := newEnv(t, envConfig{udp: rec})
	wantA(t, e.ask("MiXeD.Example.", dns.TypeA), "203.0.113.1")
	mu.Lock()
	defer mu.Unlock()
	if seen == nil {
		t.Fatal("upstream saw no query")
	}
	if !seen.RecursionDesired {
		t.Error("upstream query lacks RD")
	}
	if seen.IsEdns0() == nil {
		t.Error("upstream query lacks EDNS0")
	}
	if seen.Question[0].Name != "mixed.example." {
		t.Errorf("upstream name = %q, want lower case", seen.Question[0].Name)
	}
}

func TestBestDNSUsedOnlyAfterRace(t *testing.T) {
	e := newEnv(t, envConfig{udp: answerA("203.0.113.1", 300), best: answerA("203.0.113.3", 300)})
	wantA(t, e.ask("example.com.", dns.TypeA), "203.0.113.1")
	if n := e.bestR.queries.Load(); n != 0 {
		t.Errorf("BestDNS queries = %d, want 0", n)
	}
	if n := e.best.count("udp", netip.AddrPortFrom(bestServer, 53)); n != 0 {
		t.Errorf("BestDNS dials = %d, want 0", n)
	}
}
