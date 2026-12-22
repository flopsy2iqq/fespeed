// Package names maps destination addresses to host names and site keys
// (spec 6.2). It remembers what the DNS proxy resolved and which SNI earlier
// flows to an exact ip:port carried, and derives the site key (eTLD+1, or the
// destination subnet when no name is known) used for bindings and lists.
package names

import (
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	minTTL = 30 * time.Second
	maxTTL = time.Hour
	// sniLife is how long a name learned from a flow's SNI names its exact
	// destination ip:port (spec 6.2 source 2).
	sniLife = 10 * time.Minute
	// defaultMaxEntries bounds the DNS (ip, name) entries and, separately,
	// the learned SNI entries.
	defaultMaxEntries = 100000
)

type dnsKey struct {
	ip   netip.Addr
	name string
}

// dnsItem's value is the grouping key of the name: its SiteKey, or the name
// itself when it has none (single-label and public-suffix names).
type dnsItem = item[dnsKey, string]

// Table is the name table. It is safe for concurrent use.
type Table struct {
	now func() time.Time

	mu         sync.Mutex
	maxEntries int
	dns        *expiring[dnsKey, string]
	byIP       map[netip.Addr]map[string]*dnsItem
	sni        *expiring[netip.AddrPort, string]
}

// NewTable returns an empty table that reads time from now (time.Now when nil).
func NewTable(now func() time.Time) *Table {
	if now == nil {
		now = time.Now
	}
	t := &Table{
		now:        now,
		maxEntries: defaultMaxEntries,
		byIP:       make(map[netip.Addr]map[string]*dnsItem),
	}
	t.dns = newExpiring(func(it *dnsItem) {
		m := t.byIP[it.key.ip]
		delete(m, it.key.name)
		if len(m) == 0 {
			delete(t.byIP, it.key.ip)
		}
	})
	t.sni = newExpiring[netip.AddrPort, string](nil)
	return t
}

// AddDNS records that name resolved to ips with the given TTL. The name is
// lower-cased and loses its trailing dot; the TTL is clamped to [30 s, 1 h].
// At most 100000 (ip, name) entries are kept: expired ones are evicted first,
// then the oldest.
func (t *Table) AddDNS(name string, ips []netip.Addr, ttl time.Duration) {
	name = normalizeName(name)
	if name == "" {
		return
	}
	ttl = min(max(ttl, minTTL), maxTTL)
	group := SiteKey(name)
	if group == "" {
		group = name
	}
	now := t.now()
	expires := now.Add(ttl)

	t.mu.Lock()
	defer t.mu.Unlock()
	t.dns.prune(now)
	for _, ip := range ips {
		if !ip.IsValid() {
			continue
		}
		ip = ip.Unmap()
		it, added := t.dns.put(dnsKey{ip: ip, name: name}, group, expires, now, t.maxEntries)
		if added {
			m := t.byIP[ip]
			if m == nil {
				m = make(map[string]*dnsItem)
				t.byIP[ip] = m
			}
			m[name] = it
		}
	}
}

// LearnSNI records that a flow to dst carried name (a TLS SNI or HTTP Host)
// and lets it name exactly dst for 10 minutes. Empty names and IP literals
// are ignored.
func (t *Table) LearnSNI(dst netip.AddrPort, name string) {
	name = normalizeName(name)
	if name == "" || !dst.IsValid() {
		return
	}
	dst = normAddrPort(dst)
	now := t.now()

	t.mu.Lock()
	defer t.mu.Unlock()
	t.sni.prune(now)
	t.sni.put(dst, name, now.Add(sniLife), now, t.maxEntries)
}

// Lookup names dst (spec 6.2 sources 2 and 3): a live name learned by
// LearnSNI for exactly dst wins; otherwise, when every live DNS name of
// dst's address belongs to one and the same site (eTLD+1), the most recently
// added of them; otherwise ok is false.
func (t *Table) Lookup(dst netip.AddrPort) (name string, ok bool) {
	dst = normAddrPort(dst)
	now := t.now()

	t.mu.Lock()
	defer t.mu.Unlock()
	if it, ok := t.sni.get(dst, now); ok {
		return it.val, true
	}
	var best *dnsItem
	for _, it := range t.byIP[dst.Addr()] {
		if !it.alive(now) {
			continue
		}
		if best == nil {
			best = it
			continue
		}
		if it.val != best.val {
			return "", false // a shared (CDN) address: the site is ambiguous
		}
		if it.seq > best.seq {
			best = it
		}
	}
	if best == nil {
		return "", false
	}
	return best.key.name, true
}

// Names returns every live DNS name of ip, newest first.
func (t *Table) Names(ip netip.Addr) []string {
	ip = ip.Unmap()
	now := t.now()

	t.mu.Lock()
	defer t.mu.Unlock()
	var live []*dnsItem
	for _, it := range t.byIP[ip] {
		if it.alive(now) {
			live = append(live, it)
		}
	}
	slices.SortFunc(live, func(a, b *dnsItem) int {
		switch {
		case a.seq > b.seq:
			return -1
		case a.seq < b.seq:
			return 1
		}
		return 0
	})
	out := make([]string, len(live))
	for i, it := range live {
		out[i] = it.key.name
	}
	return out
}

// Len returns the number of live entries: DNS (ip, name) pairs plus learned
// SNI destinations.
func (t *Table) Len() int {
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.dns.prune(now)
	t.sni.prune(now)
	return t.dns.len() + t.sni.len()
}

func normAddrPort(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}
