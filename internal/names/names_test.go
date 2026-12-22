package names

import (
	"fmt"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func ip(s string) netip.Addr     { return netip.MustParseAddr(s) }
func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }
func ips(s ...string) []netip.Addr {
	out := make([]netip.Addr, len(s))
	for i, x := range s {
		out[i] = ip(x)
	}
	return out
}

func TestSiteKey(t *testing.T) {
	tests := []struct{ host, want string }{
		{"www.example.co.uk", "example.co.uk"},
		{"example.com", "example.com"},
		{"a.b.c.example.com", "example.com"},
		{"WWW.Example.COM", "example.com"},
		{"www.example.com.", "example.com"},
		{"challenges.cloudflare.com", "cloudflare.com"},
		{"rr3---sn-abc.googlevideo.com", "googlevideo.com"},
		{"user.github.io", "user.github.io"}, // private PSL section
		{"xn--80ak6aa92e.xn--p1ai", "xn--80ak6aa92e.xn--p1ai"},
		{"_dmarc.example.org", "example.org"},
		{"1.2.3.4", ""},
		{"::1", ""},
		{"[::1]", ""},
		{"2001:db8::1", ""},
		{"", ""},
		{".", ""},
		{"com", ""},
		{"co.uk", ""},
		{"localhost", ""},
		{"bad..example.com", ""},
		{".example.com", ""},
		{"exa mple.com", ""},
		{"example.com:443", ""},
		{"пример.рф", ""},
	}
	for _, tt := range tests {
		if got := SiteKey(tt.host); got != tt.want {
			t.Errorf("SiteKey(%q) = %q, want %q", tt.host, got, tt.want)
		}
	}
}

func TestSubnetKey(t *testing.T) {
	tests := []struct {
		ip   netip.Addr
		want string
	}{
		{ip("1.2.3.4"), "1.2.3.0/24"},
		{ip("192.168.1.255"), "192.168.1.0/24"},
		{ip("::ffff:1.2.3.4"), "1.2.3.0/24"},
		{ip("2001:db8:1:2::1"), "2001:db8:1::/48"},
		{ip("2a02:6b8:abcd:ffff::1"), "2a02:6b8:abcd::/48"},
		{ip("fe80::1%eth0"), "fe80::/48"},
		{netip.Addr{}, ""},
	}
	for _, tt := range tests {
		if got := SubnetKey(tt.ip); got != tt.want {
			t.Errorf("SubnetKey(%v) = %q, want %q", tt.ip, got, tt.want)
		}
	}
}

func TestKeyFor(t *testing.T) {
	if got := KeyFor("cdn.example.com", ip("1.2.3.4")); got != "example.com" {
		t.Errorf("KeyFor(host) = %q", got)
	}
	if got := KeyFor("", ip("1.2.3.4")); got != "1.2.3.0/24" {
		t.Errorf("KeyFor(no host) = %q", got)
	}
	if got := KeyFor("5.6.7.8", ip("1.2.3.4")); got != "1.2.3.0/24" {
		t.Errorf("KeyFor(IP literal host) = %q", got)
	}
}

func TestAddDNSNormalizesName(t *testing.T) {
	clk := newClock()
	tb := NewTable(clk.Now)
	tb.AddDNS("WWW.Example.COM.", ips("1.2.3.4"), time.Minute)
	if got := tb.Names(ip("1.2.3.4")); !reflect.DeepEqual(got, []string{"www.example.com"}) {
		t.Errorf("Names = %q", got)
	}
	name, ok := tb.Lookup(ap("1.2.3.4:443"))
	if !ok || name != "www.example.com" {
		t.Errorf("Lookup = %q, %v", name, ok)
	}
}

func TestAddDNSIgnoresEmptyNameAndInvalidIP(t *testing.T) {
	tb := NewTable(newClock().Now)
	tb.AddDNS("", ips("1.2.3.4"), time.Minute)
	tb.AddDNS(".", ips("1.2.3.4"), time.Minute)
	tb.AddDNS("example.com", []netip.Addr{{}}, time.Minute)
	if n := tb.Len(); n != 0 {
		t.Errorf("Len = %d, want 0", n)
	}
}

func TestTTLClamp(t *testing.T) {
	tests := []struct {
		name    string
		ttl     time.Duration
		aliveAt time.Duration
		goneAt  time.Duration
	}{
		{"zero ttl becomes 30s", 0, 29 * time.Second, 31 * time.Second},
		{"short ttl becomes 30s", time.Second, 29 * time.Second, 31 * time.Second},
		{"normal ttl", 5 * time.Minute, 5*time.Minute - time.Second, 5*time.Minute + time.Second},
		{"long ttl capped at 1h", 48 * time.Hour, 59 * time.Minute, 61 * time.Minute},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clk := newClock()
			tb := NewTable(clk.Now)
			tb.AddDNS("example.com", ips("1.2.3.4"), tt.ttl)
			clk.Advance(tt.aliveAt)
			if _, ok := tb.Lookup(ap("1.2.3.4:443")); !ok {
				t.Errorf("entry gone at %v", tt.aliveAt)
			}
			clk.Advance(tt.goneAt - tt.aliveAt)
			if name, ok := tb.Lookup(ap("1.2.3.4:443")); ok {
				t.Errorf("entry %q still alive at %v", name, tt.goneAt)
			}
			if n := tb.Len(); n != 0 {
				t.Errorf("Len = %d after expiry, want 0", n)
			}
		})
	}
}

func TestLookupPrefersLearnedSNI(t *testing.T) {
	clk := newClock()
	tb := NewTable(clk.Now)
	tb.AddDNS("www.example.com", ips("1.2.3.4"), time.Hour)
	tb.LearnSNI(ap("1.2.3.4:443"), "Video.Other.NET")

	if name, ok := tb.Lookup(ap("1.2.3.4:443")); !ok || name != "video.other.net" {
		t.Errorf("Lookup(learned dst) = %q, %v; want video.other.net", name, ok)
	}
	// Another port of the same IP is not covered by the learned entry.
	if name, ok := tb.Lookup(ap("1.2.3.4:8443")); !ok || name != "www.example.com" {
		t.Errorf("Lookup(other port) = %q, %v; want www.example.com", name, ok)
	}
}

func TestLearnedSNIExpiresAfter10Minutes(t *testing.T) {
	clk := newClock()
	tb := NewTable(clk.Now)
	tb.AddDNS("www.example.com", ips("1.2.3.4"), time.Hour)
	tb.LearnSNI(ap("1.2.3.4:443"), "video.other.net")
	clk.Advance(10*time.Minute - time.Second)
	if name, _ := tb.Lookup(ap("1.2.3.4:443")); name != "video.other.net" {
		t.Errorf("before 10 min: %q", name)
	}
	clk.Advance(2 * time.Second)
	if name, _ := tb.Lookup(ap("1.2.3.4:443")); name != "www.example.com" {
		t.Errorf("after 10 min: %q, want the DNS name", name)
	}
}

func TestLearnSNIRenews(t *testing.T) {
	clk := newClock()
	tb := NewTable(clk.Now)
	tb.LearnSNI(ap("1.2.3.4:443"), "a.example.com")
	clk.Advance(8 * time.Minute)
	tb.LearnSNI(ap("1.2.3.4:443"), "b.example.com")
	clk.Advance(8 * time.Minute)
	if name, ok := tb.Lookup(ap("1.2.3.4:443")); !ok || name != "b.example.com" {
		t.Errorf("Lookup = %q, %v; want the renewed b.example.com", name, ok)
	}
}

func TestLearnSNIIgnoresUnusableNames(t *testing.T) {
	tb := NewTable(newClock().Now)
	tb.LearnSNI(ap("1.2.3.4:443"), "")
	tb.LearnSNI(ap("1.2.3.4:443"), "5.6.7.8")
	tb.LearnSNI(netip.AddrPort{}, "example.com")
	if name, ok := tb.Lookup(ap("1.2.3.4:443")); ok {
		t.Errorf("Lookup = %q, want not ok", name)
	}
	if n := tb.Len(); n != 0 {
		t.Errorf("Len = %d, want 0", n)
	}
}

func TestLookupCDNWithTwoSitesIsUnknown(t *testing.T) {
	clk := newClock()
	tb := NewTable(clk.Now)
	tb.AddDNS("www.foo.com", ips("104.16.1.1"), time.Hour)
	tb.AddDNS("static.bar.org", ips("104.16.1.1", "104.16.1.2"), time.Hour)
	if name, ok := tb.Lookup(ap("104.16.1.1:443")); ok {
		t.Errorf("Lookup(shared CDN IP) = %q, want not ok", name)
	}
	if name, ok := tb.Lookup(ap("104.16.1.2:443")); !ok || name != "static.bar.org" {
		t.Errorf("Lookup(single-site IP) = %q, %v", name, ok)
	}
	// A learned SNI still names the exact destination.
	tb.LearnSNI(ap("104.16.1.1:443"), "www.foo.com")
	if name, ok := tb.Lookup(ap("104.16.1.1:443")); !ok || name != "www.foo.com" {
		t.Errorf("Lookup(learned on CDN IP) = %q, %v", name, ok)
	}
}

func TestLookupSameSiteReturnsNewest(t *testing.T) {
	clk := newClock()
	tb := NewTable(clk.Now)
	tb.AddDNS("img.example.com", ips("1.2.3.4"), time.Hour)
	clk.Advance(time.Second)
	tb.AddDNS("www.example.com", ips("1.2.3.4"), time.Hour)
	if name, ok := tb.Lookup(ap("1.2.3.4:443")); !ok || name != "www.example.com" {
		t.Errorf("Lookup = %q, %v; want newest www.example.com", name, ok)
	}
	clk.Advance(time.Second)
	tb.AddDNS("img.example.com", ips("1.2.3.4"), time.Hour) // re-added: newest again
	if name, ok := tb.Lookup(ap("1.2.3.4:443")); !ok || name != "img.example.com" {
		t.Errorf("Lookup = %q, %v; want re-added img.example.com", name, ok)
	}
}

func TestLookupIgnoresExpiredOtherSite(t *testing.T) {
	clk := newClock()
	tb := NewTable(clk.Now)
	tb.AddDNS("old.foo.com", ips("1.2.3.4"), 30*time.Second)
	tb.AddDNS("www.bar.com", ips("1.2.3.4"), time.Hour)
	if _, ok := tb.Lookup(ap("1.2.3.4:443")); ok {
		t.Fatal("two live sites: want not ok")
	}
	clk.Advance(31 * time.Second)
	if name, ok := tb.Lookup(ap("1.2.3.4:443")); !ok || name != "www.bar.com" {
		t.Errorf("Lookup = %q, %v; want www.bar.com once old.foo.com expired", name, ok)
	}
}

func TestLookupSingleLabelNames(t *testing.T) {
	tb := NewTable(newClock().Now)
	tb.AddDNS("router", ips("192.168.1.1"), time.Hour)
	if name, ok := tb.Lookup(ap("192.168.1.1:80")); !ok || name != "router" {
		t.Errorf("Lookup = %q, %v; want router", name, ok)
	}
	tb.AddDNS("nas", ips("192.168.1.1"), time.Hour)
	if name, ok := tb.Lookup(ap("192.168.1.1:80")); ok {
		t.Errorf("two unrelated names: Lookup = %q, want not ok", name)
	}
}

func TestLookupUnknown(t *testing.T) {
	tb := NewTable(newClock().Now)
	if name, ok := tb.Lookup(ap("9.9.9.9:443")); ok || name != "" {
		t.Errorf("Lookup = %q, %v", name, ok)
	}
}

func TestLookupMappedAddress(t *testing.T) {
	tb := NewTable(newClock().Now)
	tb.AddDNS("example.com", ips("::ffff:1.2.3.4"), time.Hour)
	if name, ok := tb.Lookup(ap("1.2.3.4:443")); !ok || name != "example.com" {
		t.Errorf("Lookup(plain v4) = %q, %v", name, ok)
	}
	if name, ok := tb.Lookup(ap("[::ffff:1.2.3.4]:443")); !ok || name != "example.com" {
		t.Errorf("Lookup(mapped) = %q, %v", name, ok)
	}
}

func TestNamesNewestFirst(t *testing.T) {
	clk := newClock()
	tb := NewTable(clk.Now)
	tb.AddDNS("a.foo.com", ips("1.2.3.4"), time.Hour)
	clk.Advance(time.Second)
	tb.AddDNS("b.bar.com", ips("1.2.3.4"), 30*time.Second)
	clk.Advance(time.Second)
	tb.AddDNS("c.baz.com", ips("1.2.3.4", "5.6.7.8"), time.Hour)
	want := []string{"c.baz.com", "b.bar.com", "a.foo.com"}
	if got := tb.Names(ip("1.2.3.4")); !reflect.DeepEqual(got, want) {
		t.Errorf("Names = %q, want %q", got, want)
	}
	clk.Advance(time.Minute)
	want = []string{"c.baz.com", "a.foo.com"}
	if got := tb.Names(ip("1.2.3.4")); !reflect.DeepEqual(got, want) {
		t.Errorf("Names after expiry = %q, want %q", got, want)
	}
	if got := tb.Names(ip("9.9.9.9")); len(got) != 0 {
		t.Errorf("Names(unknown) = %q", got)
	}
}

func TestLenCountsLiveEntries(t *testing.T) {
	clk := newClock()
	tb := NewTable(clk.Now)
	tb.AddDNS("example.com", ips("1.2.3.4", "1.2.3.5"), time.Hour)
	tb.AddDNS("example.com", ips("1.2.3.4"), time.Hour) // same pair: no new entry
	tb.AddDNS("other.com", ips("1.2.3.4"), 30*time.Second)
	tb.LearnSNI(ap("1.2.3.4:443"), "example.com")
	if n := tb.Len(); n != 4 {
		t.Errorf("Len = %d, want 4", n)
	}
	clk.Advance(time.Minute)
	if n := tb.Len(); n != 3 {
		t.Errorf("Len after expiry = %d, want 3", n)
	}
}

func TestBoundEvictsExpiredFirstThenOldest(t *testing.T) {
	clk := newClock()
	tb := NewTable(clk.Now)
	tb.maxEntries = 3

	tb.AddDNS("a.example.com", ips("10.0.0.1"), time.Hour) // oldest, long-lived
	clk.Advance(time.Second)
	tb.AddDNS("b.example.com", ips("10.0.0.2"), 30*time.Second) // will expire
	clk.Advance(time.Second)
	tb.AddDNS("c.example.com", ips("10.0.0.3"), time.Hour)
	clk.Advance(40 * time.Second) // b expired, a is oldest

	tb.AddDNS("d.example.com", ips("10.0.0.4"), time.Hour)
	if got := tb.Names(ip("10.0.0.1")); len(got) != 1 {
		t.Errorf("a evicted although an expired entry existed")
	}
	tb.AddDNS("e.example.com", ips("10.0.0.5"), time.Hour)
	if got := tb.Names(ip("10.0.0.1")); len(got) != 0 {
		t.Errorf("oldest entry a not evicted: %q", got)
	}
	for _, s := range []string{"10.0.0.3", "10.0.0.4", "10.0.0.5"} {
		if got := tb.Names(ip(s)); len(got) != 1 {
			t.Errorf("Names(%s) = %q, want one name", s, got)
		}
	}
	if n := tb.Len(); n != 3 {
		t.Errorf("Len = %d, want 3", n)
	}
}

func TestBoundRefreshMakesEntryYoung(t *testing.T) {
	clk := newClock()
	tb := NewTable(clk.Now)
	tb.maxEntries = 2
	tb.AddDNS("a.example.com", ips("10.0.0.1"), time.Hour)
	clk.Advance(time.Second)
	tb.AddDNS("b.example.com", ips("10.0.0.2"), time.Hour)
	clk.Advance(time.Second)
	tb.AddDNS("a.example.com", ips("10.0.0.1"), time.Hour) // refresh a
	tb.AddDNS("c.example.com", ips("10.0.0.3"), time.Hour) // evicts b, the oldest now
	if got := tb.Names(ip("10.0.0.2")); len(got) != 0 {
		t.Errorf("b not evicted: %q", got)
	}
	if got := tb.Names(ip("10.0.0.1")); len(got) != 1 {
		t.Errorf("refreshed a evicted")
	}
}

func TestDefaultBound(t *testing.T) {
	tb := NewTable(newClock().Now)
	if tb.maxEntries != 100000 {
		t.Fatalf("maxEntries = %d, want 100000", tb.maxEntries)
	}
	for i := range 100001 {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		tb.AddDNS("example.com", []netip.Addr{a}, time.Hour)
	}
	if n := tb.Len(); n != 100000 {
		t.Errorf("Len = %d, want 100000", n)
	}
	if got := tb.Names(netip.AddrFrom4([4]byte{10, 0, 0, 0})); len(got) != 0 {
		t.Errorf("first entry not evicted")
	}
}

func TestLearnedSNIBound(t *testing.T) {
	tb := NewTable(newClock().Now)
	tb.maxEntries = 2
	tb.LearnSNI(ap("1.1.1.1:443"), "a.example.com")
	tb.LearnSNI(ap("1.1.1.2:443"), "b.example.com")
	tb.LearnSNI(ap("1.1.1.3:443"), "c.example.com")
	if _, ok := tb.Lookup(ap("1.1.1.1:443")); ok {
		t.Errorf("oldest learned entry not evicted")
	}
	if _, ok := tb.Lookup(ap("1.1.1.3:443")); !ok {
		t.Errorf("newest learned entry missing")
	}
}

func TestConcurrentUse(t *testing.T) {
	tb := NewTable(time.Now)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 2000 {
				a := netip.AddrFrom4([4]byte{10, byte(g), byte(i >> 8), byte(i)})
				name := fmt.Sprintf("h%d.site%d.com", i, g)
				tb.AddDNS(name, []netip.Addr{a}, time.Minute)
				tb.LearnSNI(netip.AddrPortFrom(a, 443), name)
				if got, ok := tb.Lookup(netip.AddrPortFrom(a, 443)); !ok || got != name {
					t.Errorf("Lookup(%v) = %q, %v; want %q", a, got, ok, name)
					return
				}
				_ = tb.Names(a)
				_ = tb.Len()
			}
		}()
	}
	wg.Wait()
}
