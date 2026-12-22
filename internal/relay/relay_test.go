package relay

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/balancer"
	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/sniff"
)

func TestBuildAttempts(t *testing.T) {
	src := newFakeSource(linkA, linkB, linkC)
	type at struct {
		id    model.LinkID
		after time.Duration
	}
	for _, tc := range []struct {
		name string
		d    balancer.Decision
		skip model.LinkID
		want []at
	}{
		{
			name: "hedged",
			d:    balancer.Decision{Link: linkA, Fallbacks: []model.LinkID{linkB, linkC}, HedgeAfter: 1200 * time.Millisecond},
			want: []at{{linkA, 0}, {linkB, 1200 * time.Millisecond}, {linkC, 2400 * time.Millisecond}},
		},
		{
			name: "hedge at once",
			d:    balancer.Decision{Link: linkA, Fallbacks: []model.LinkID{linkB}, HedgeAfter: time.Nanosecond},
			want: []at{{linkA, 0}, {linkB, time.Nanosecond}},
		},
		{
			name: "no hedge: fallbacks only after a retryable failure",
			d:    balancer.Decision{Link: linkA, Fallbacks: []model.LinkID{linkB, linkC}},
			want: []at{{linkA, 0}, {linkB, noHedge}, {linkC, noHedge}},
		},
		{
			name: "unresolvable links are skipped",
			d:    balancer.Decision{Link: "{00000000-0000-0000-0000-0000000000FF}", Fallbacks: []model.LinkID{linkB, linkC}, HedgeAfter: time.Second},
			want: []at{{linkB, 0}, {linkC, time.Second}},
		},
		{
			name: "skip and duplicates",
			d:    balancer.Decision{Link: linkA, Fallbacks: []model.LinkID{linkA, linkB, linkC}, HedgeAfter: time.Second},
			skip: linkB,
			want: []at{{linkA, 0}, {linkC, time.Second}},
		},
		{
			name: "no candidate",
			d:    balancer.Decision{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []at
			for _, a := range buildAttempts(tc.d, src.Link, tc.skip) {
				if a.Link.IPv4 != loopbackIP || a.Link.IfIndex == 0 {
					t.Errorf("attempt %s has no binding: %+v", a.Link.ID, a.Link)
				}
				got = append(got, at{a.Link.ID, a.After})
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("attempts = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAccountSuccess(t *testing.T) {
	h := &recHealth{}
	res := dialer.Result{
		Link: linkB,
		Errors: []dialer.LinkError{
			{Link: linkA, Fail: dialer.FailTimeout},
			{Link: linkC, Fail: dialer.FailCanceled}, // not a link failure
		},
		Overtaken: []model.LinkID{linkC, linkA},
	}
	account(h, res, nil)
	timeouts, successes := h.get()
	slices.Sort(timeouts)
	if !slices.Equal(timeouts, []model.LinkID{linkA, linkC}) {
		t.Errorf("timeouts = %v, want A and C once each", timeouts)
	}
	if !slices.Equal(successes, []model.LinkID{linkB}) {
		t.Errorf("successes = %v, want B", successes)
	}
}

func TestAccountRefusedCountsAsAnswer(t *testing.T) {
	h := &recHealth{}
	le := dialer.LinkError{Link: linkA, Fail: dialer.FailRefused, Err: errors.New("refused")}
	res := dialer.Result{Errors: []dialer.LinkError{le}}
	account(h, res, fmt.Errorf("dialer: dial x: %w", le))
	timeouts, successes := h.get()
	if len(timeouts) != 0 || !slices.Equal(successes, []model.LinkID{linkA}) {
		t.Errorf("timeouts %v successes %v, want only success on A", timeouts, successes)
	}
}

func TestAccountFailureEverywhereBlamesDestination(t *testing.T) {
	h := &recHealth{}
	res := dialer.Result{Errors: []dialer.LinkError{
		{Link: linkA, Fail: dialer.FailTimeout},
		{Link: linkB, Fail: dialer.FailUnreachable},
	}}
	account(h, res, errors.New("dialer: dial x: timeout"))
	if timeouts, successes := h.get(); len(timeouts)+len(successes) != 0 {
		t.Errorf("timeouts %v successes %v, want nothing", timeouts, successes)
	}
	account(nil, res, nil) // a nil Health is allowed
}

func TestWatchdogTimeout(t *testing.T) {
	for _, tc := range []struct{ rtt, want time.Duration }{
		{0, 1500 * time.Millisecond},
		{100 * time.Millisecond, 1500 * time.Millisecond},
		{500 * time.Millisecond, 2 * time.Second},
		{2 * time.Second, 4 * time.Second},
	} {
		if got := watchdogTimeout(tc.rtt); got != tc.want {
			t.Errorf("watchdogTimeout(%v) = %v, want %v", tc.rtt, got, tc.want)
		}
	}
}

func TestWatchable(t *testing.T) {
	hello := clientHello("example.com", false, 0)
	for _, tc := range []struct {
		name  string
		first []byte
		want  bool
	}{
		{"client hello", hello, true},
		{"client hello with trailing bytes", append(clientHello("example.com", false, 0), 1, 2, 3), true},
		{"0-RTT client hello", clientHello("example.com", true, 0), false},
		{"partial client hello", hello[:len(hello)-3], false},
		{"http", []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"), false},
		{"nothing", nil, false},
	} {
		if got := watchable(tc.first); got != tc.want {
			t.Errorf("%s: watchable = %v, want %v", tc.name, got, tc.want)
		}
	}
	if res, need, err := sniff.ParseTLS(hello); err != nil || need || res.Host != "example.com" {
		t.Fatalf("test ClientHello does not parse: %+v need=%v err=%v", res, need, err)
	}
}

func TestNeedSniff(t *testing.T) {
	clk := newClock()
	d := testDeps(clk, linkA)
	r := New(d)
	defer r.Close()
	web := netip.MustParseAddrPort("198.51.100.7:443")

	for _, tc := range []struct {
		dst   netip.AddrPort
		known bool
		class model.FlowClass
		want  bool
	}{
		{web, false, model.ClassBulk, true},
		{netip.MustParseAddrPort("198.51.100.7:80"), false, model.ClassBulk, true},
		{netip.MustParseAddrPort("198.51.100.7:8080"), false, model.ClassBulk, true},
		{netip.MustParseAddrPort("198.51.100.7:8443"), false, model.ClassBulk, true},
		{netip.MustParseAddrPort("198.51.100.7:22"), false, model.ClassBulk, false},
		{web, true, model.ClassBulk, false},
		{web, false, model.ClassSensitive, false},
		{web, false, model.ClassLocal, false},
	} {
		if got := r.needSniff(tc.dst, tc.known, tc.class); got != tc.want {
			t.Errorf("stable: needSniff(%v, known=%v, %v) = %v, want %v", tc.dst, tc.known, tc.class, got, tc.want)
		}
	}

	d.Balancer.SetMode(model.ModeMax)
	// Nothing is known about the address: it may be a sensitive site.
	if !r.needSniff(web, false, model.ClassBulk) {
		t.Error("max mode, unknown address: want sniff")
	}
	// An ambiguous address whose names are all ordinary sites needs no name.
	shared := netip.MustParseAddrPort("198.51.100.8:443")
	d.Names.AddDNS("a.example.com", []netip.Addr{shared.Addr()}, time.Minute)
	d.Names.AddDNS("b.example.org", []netip.Addr{shared.Addr()}, time.Minute)
	if _, ok := d.Names.Lookup(shared); ok {
		t.Fatal("test address is not ambiguous")
	}
	if r.needSniff(shared, false, model.ClassBulk) {
		t.Error("max mode, only ordinary names: want no sniff")
	}
	// One of the names is a sensitive site: the name decides the binding.
	d.Names.AddDNS("online.sberbank.ru", []netip.Addr{shared.Addr()}, time.Minute)
	if !r.needSniff(shared, false, model.ClassBulk) {
		t.Error("max mode, a sensitive candidate: want sniff")
	}
}
