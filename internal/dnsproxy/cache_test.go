package dnsproxy

import (
	"fmt"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestCacheHitAndExpiry(t *testing.T) {
	e := newEnv(t, envConfig{udp: answerA("203.0.113.1", 300)})
	wantA(t, e.ask("example.com.", dns.TypeA), "203.0.113.1")
	if n := e.udp.queries.Load(); n != 1 {
		t.Fatalf("upstream queries = %d, want 1", n)
	}

	e.clock.Advance(100 * time.Second)
	m := e.ask("Example.COM.", dns.TypeA) // case-insensitive key
	wantA(t, m, "203.0.113.1")
	if ttl := m.Answer[0].Header().Ttl; ttl != 200 {
		t.Errorf("cached TTL = %d, want 200", ttl)
	}
	if n := e.udp.queries.Load(); n != 1 {
		t.Fatalf("upstream queries after cache hit = %d, want 1", n)
	}

	e.clock.Advance(201 * time.Second)
	wantA(t, e.ask("example.com.", dns.TypeA), "203.0.113.1")
	if n := e.udp.queries.Load(); n != 2 {
		t.Fatalf("upstream queries after expiry = %d, want 2", n)
	}
}

func TestCacheKeyHasTypeAndClass(t *testing.T) {
	txt := func(q *dns.Msg) *dns.Msg {
		if q.Question[0].Qtype == dns.TypeTXT {
			return reply(q, dns.RcodeSuccess, &dns.TXT{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
				Txt: []string{"hello"},
			})
		}
		return answerA("203.0.113.1", 300)(q)
	}
	e := newEnv(t, envConfig{udp: txt})
	wantA(t, e.ask("example.com.", dns.TypeA), "203.0.113.1")
	m := e.ask("example.com.", dns.TypeTXT)
	if len(m.Answer) != 1 || m.Answer[0].Header().Rrtype != dns.TypeTXT {
		t.Fatalf("TXT answer = %v", m.Answer)
	}
	q, _ := query(t, "example.com.", dns.TypeA)
	q.Question[0].Qclass = dns.ClassCHAOS
	wire, _ := q.Pack()
	e.exchange(q, wire)
	if n := e.udp.queries.Load(); n != 3 {
		t.Fatalf("upstream queries = %d, want 3 (one per type/class)", n)
	}
}

func TestCacheTTLClamp(t *testing.T) {
	// A 5 s TTL is cached for 30 s.
	e := newEnv(t, envConfig{udp: answerA("203.0.113.1", 5)})
	e.ask("short.example.", dns.TypeA)
	e.clock.Advance(20 * time.Second)
	m := e.ask("short.example.", dns.TypeA)
	if n := e.udp.queries.Load(); n != 1 {
		t.Fatalf("queries at +20s = %d, want 1 (cached for 30s)", n)
	}
	if ttl := m.Answer[0].Header().Ttl; ttl > 5 {
		t.Errorf("served TTL = %d, want at most the original 5", ttl)
	}
	e.clock.Advance(11 * time.Second)
	e.ask("short.example.", dns.TypeA)
	if n := e.udp.queries.Load(); n != 2 {
		t.Fatalf("queries at +31s = %d, want 2", n)
	}

	// A 2 h TTL is cached for 1 h.
	e = newEnv(t, envConfig{udp: answerA("203.0.113.1", 7200)})
	e.ask("long.example.", dns.TypeA)
	e.clock.Advance(3599 * time.Second)
	m = e.ask("long.example.", dns.TypeA)
	if n := e.udp.queries.Load(); n != 1 {
		t.Fatalf("queries at +3599s = %d, want 1", n)
	}
	if ttl := m.Answer[0].Header().Ttl; ttl != 1 {
		t.Errorf("served TTL = %d, want 1 (remaining cache life)", ttl)
	}
	e.clock.Advance(2 * time.Second)
	e.ask("long.example.", dns.TypeA)
	if n := e.udp.queries.Load(); n != 2 {
		t.Fatalf("queries at +3601s = %d, want 2", n)
	}
}

func TestCacheNegative(t *testing.T) {
	nodata := func(q *dns.Msg) *dns.Msg { return reply(q, dns.RcodeSuccess) }
	for _, tc := range []struct {
		name string
		h    handler
	}{{"nxdomain", answerRcode(dns.RcodeNameError)}, {"nodata", nodata}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, envConfig{udp: tc.h})
			e.ask("neg.example.", dns.TypeA)
			e.clock.Advance(29 * time.Second)
			e.ask("neg.example.", dns.TypeA)
			if n := e.udp.queries.Load(); n != 1 {
				t.Fatalf("queries at +29s = %d, want 1", n)
			}
			e.clock.Advance(2 * time.Second)
			e.ask("neg.example.", dns.TypeA)
			if n := e.udp.queries.Load(); n != 2 {
				t.Fatalf("queries at +31s = %d, want 2", n)
			}
		})
	}
}

func TestServfailNotCached(t *testing.T) {
	e := newEnv(t, envConfig{udp: answerRcode(dns.RcodeServerFailure)})
	wantRcode(t, e.ask("broken.example.", dns.TypeA), dns.RcodeServerFailure)
	wantRcode(t, e.ask("broken.example.", dns.TypeA), dns.RcodeServerFailure)
	if n := e.udp.queries.Load(); n != 2 {
		t.Fatalf("queries = %d, want 2 (SERVFAIL is not cached)", n)
	}
}

func TestTruncatedNotCached(t *testing.T) {
	// UDP says TC, TCP is down: the truncated reply is passed on but not cached.
	tc := func(q *dns.Msg) *dns.Msg {
		m := reply(q, dns.RcodeSuccess, rrA(q.Question[0].Name, "203.0.113.1", 300))
		m.Truncated = true
		return m
	}
	e := newEnv(t, envConfig{udp: tc})
	m := e.ask("tc.example.", dns.TypeA)
	wantA(t, m, "203.0.113.1")
	if !m.Truncated {
		t.Error("TC bit of the partial answer was dropped")
	}
	e.ask("tc.example.", dns.TypeA)
	if n := e.udp.queries.Load(); n != 2 {
		t.Fatalf("upstream queries = %d, want 2 (truncated answers are not cached)", n)
	}
}

func TestFlushCache(t *testing.T) {
	e := newEnv(t, envConfig{udp: answerA("203.0.113.1", 300)})
	e.ask("example.com.", dns.TypeA)
	e.ask("example.com.", dns.TypeA)
	e.s.FlushCache()
	e.ask("example.com.", dns.TypeA)
	if n := e.udp.queries.Load(); n != 2 {
		t.Fatalf("queries = %d, want 2", n)
	}
}

func TestCacheCapacity(t *testing.T) {
	c := newCache(maxCacheEntries)
	now := time.Unix(1_000_000, 0)
	key := func(i int) cacheKey {
		return cacheKey{name: fmt.Sprintf("n%d.example.", i), qtype: dns.TypeA, qclass: dns.ClassINET}
	}
	for i := range maxCacheEntries + 1 {
		q := new(dns.Msg)
		q.SetQuestion(key(i).name, dns.TypeA)
		c.put(key(i), reply(q, dns.RcodeSuccess, rrA(key(i).name, "203.0.113.1", 300)), now)
	}
	if n := c.len(); n != maxCacheEntries {
		t.Fatalf("len = %d, want %d", n, maxCacheEntries)
	}
	if maxCacheEntries != 10000 {
		t.Fatalf("maxCacheEntries = %d, want 10000", maxCacheEntries)
	}
	if _, ok := c.get(key(0), now); ok {
		t.Error("oldest entry was not evicted")
	}
	if _, ok := c.get(key(maxCacheEntries), now); !ok {
		t.Error("newest entry missing")
	}
}

func TestCacheGetReturnsCopy(t *testing.T) {
	c := newCache(10)
	now := time.Unix(1_000_000, 0)
	k := cacheKey{name: "example.com.", qtype: dns.TypeA, qclass: dns.ClassINET}
	q := new(dns.Msg)
	q.SetQuestion(k.name, dns.TypeA)
	c.put(k, reply(q, dns.RcodeSuccess, rrA(k.name, "203.0.113.1", 300)), now)
	m, _ := c.get(k, now)
	m.Answer[0].(*dns.A).A[3] = 99
	m2, _ := c.get(k, now)
	if got := aIPs(m2); len(got) != 1 || got[0] != "203.0.113.1" {
		t.Fatalf("cache entry mutated through a returned copy: %v", got)
	}
}
