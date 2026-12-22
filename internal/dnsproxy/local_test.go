package dnsproxy

import (
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestIsLocalName(t *testing.T) {
	suffixes := []string{"Corp.Example", ".home.", ""}
	cases := []struct {
		name string
		want bool
	}{
		{"router.", true},
		{"wpad.", true},
		{"nas.lan.", true},
		{"lan.", true},
		{"printer.home.arpa.", true},
		{"pc.corp.example.", true},
		{"corp.example.", true},
		{"notcorp.example.", false},
		{"box.home.", true},
		{"1.3.168.192.in-addr.arpa.", true},
		{"168.192.in-addr.arpa.", true},
		{"5.0.0.10.in-addr.arpa.", true},
		{"1.0.16.172.in-addr.arpa.", true},
		{"1.0.31.172.in-addr.arpa.", true},
		{"1.0.32.172.in-addr.arpa.", false},
		{"1.0.15.172.in-addr.arpa.", false},
		{"1.1.254.169.in-addr.arpa.", true},
		{"8.8.8.8.in-addr.arpa.", false},
		{"1.169.192.in-addr.arpa.", false},
		{"ya.ru.", false},
		{"example.com.", false},
		{"lan.example.com.", false},
		{".", false},
	}
	for _, c := range cases {
		if got := isLocalName(c.name, suffixes); got != c.want {
			t.Errorf("isLocalName(%q) = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestLocalNameRoutedToPrimary(t *testing.T) {
	ptr := func(q *dns.Msg) *dns.Msg {
		if q.Question[0].Qtype == dns.TypePTR {
			return reply(q, dns.RcodeSuccess, &dns.PTR{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60},
				Ptr: "nas.lan.",
			})
		}
		return answerA("192.168.3.10", 60)(q)
	}
	e := newEnv(t, envConfig{
		udp:      answerA("203.0.113.1", 300),
		doh:      answerA("203.0.113.2", 300),
		primary:  ptr,
		suffixes: []string{"corp.example"},
	})
	for _, name := range []string{"NAS.lan.", "router.", "printer.home.arpa.", "pc.corp.example."} {
		wantA(t, e.ask(name, dns.TypeA), "192.168.3.10")
	}
	m := e.ask("10.3.168.192.in-addr.arpa.", dns.TypePTR)
	wantRcode(t, m, dns.RcodeSuccess)
	if len(m.Answer) != 1 || m.Answer[0].(*dns.PTR).Ptr != "nas.lan." {
		t.Fatalf("PTR answer = %v", m.Answer)
	}
	if e.best.total() != 0 {
		t.Errorf("local names dialled through the best source %d times", e.best.total())
	}
	if n := e.primR.queries.Load(); n != 5 {
		t.Errorf("primary DNS queries = %d, want 5", n)
	}
	// Local answers feed OnAnswer too.
	if got := e.onAnswers(); len(got) != 4 || got[0].name != "nas.lan" {
		t.Errorf("OnAnswer = %+v", got)
	}
}

func TestLocalNameWithoutPrimaryServfail(t *testing.T) {
	e := newEnv(t, envConfig{udp: answerA("203.0.113.1", 300)})
	e.s.o.PrimaryDNS = nil
	wantRcode(t, e.ask("nas.lan.", dns.TypeA), dns.RcodeServerFailure)
	e.s.o.PrimaryDNS = func() []netip.Addr { return nil }
	wantRcode(t, e.ask("nas.lan.", dns.TypeA), dns.RcodeServerFailure)
	if e.best.total() != 0 {
		t.Errorf("local name went to the best source")
	}
}

func TestLocalNamePrimaryDownServfail(t *testing.T) {
	e := newEnv(t, envConfig{udp: answerA("203.0.113.1", 300), primary: silent})
	start := time.Now()
	wantRcode(t, e.ask("nas.lan.", dns.TypeA), dns.RcodeServerFailure)
	if d := time.Since(start); d < 300*time.Millisecond || d > 2*time.Second {
		t.Errorf("SERVFAIL after %v, want about the 400ms local timeout", d)
	}
	if e.best.total() != 0 {
		t.Errorf("local name went to the best source")
	}
}

func TestLocalNamePrefersPositiveAnswer(t *testing.T) {
	// A public resolver in the DHCP list says NXDOMAIN at once; the router
	// answers a little later. The router's answer wins.
	e := newEnv(t, envConfig{
		primary:  delayed(50*time.Millisecond, answerA("192.168.3.10", 60)),
		primary2: answerRcode(dns.RcodeNameError),
	})
	wantA(t, e.ask("nas.lan.", dns.TypeA), "192.168.3.10")
}

func TestLocalNameNegativeAfterGrace(t *testing.T) {
	// Only a negative answer arrives; it is returned after the grace period
	// instead of waiting for the full local timeout.
	e := newEnv(t, envConfig{primary: silent, primary2: answerRcode(dns.RcodeNameError)})
	start := time.Now()
	wantRcode(t, e.ask("nothing.lan.", dns.TypeA), dns.RcodeNameError)
	if d := time.Since(start); d > 350*time.Millisecond {
		t.Errorf("NXDOMAIN after %v, want about the 100ms grace", d)
	}
}

func TestLocalNameSecondServer(t *testing.T) {
	e := newEnv(t, envConfig{primary2: answerA("192.168.3.11", 60)})
	// primaryDNS1 has no route: dialing it fails at once.
	e.s.o.PrimaryDNS = func() []netip.Addr { return []netip.Addr{primaryDNS1, primaryDNS2} }
	wantA(t, e.ask("nas.lan.", dns.TypeA), "192.168.3.11")
}
