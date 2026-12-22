package dnsproxy

import (
	"container/list"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Cache bounds (spec 6.9).
const (
	maxCacheEntries = 10000
	minCacheTTL     = 30 * time.Second
	maxCacheTTL     = time.Hour
	negativeTTL     = 30 * time.Second
)

// cacheKey identifies a cached answer. name is canonical: lower case and
// fully qualified.
type cacheKey struct {
	name          string
	qtype, qclass uint16
}

func keyOf(q dns.Question) cacheKey {
	return cacheKey{name: dns.CanonicalName(q.Name), qtype: q.Qtype, qclass: q.Qclass}
}

type cacheEntry struct {
	key     cacheKey
	msg     *dns.Msg // never modified once stored
	expires time.Time
}

// cache is a bounded LRU of upstream replies, safe for concurrent use.
type cache struct {
	mu      sync.Mutex
	max     int
	entries map[cacheKey]*list.Element
	lru     *list.List // front is the most recently used
}

func newCache(max int) *cache {
	return &cache{max: max, entries: make(map[cacheKey]*list.Element), lru: list.New()}
}

// get returns a copy of the reply cached under k, with every TTL lowered to
// the remaining cache life.
func (c *cache) get(k cacheKey, now time.Time) (*dns.Msg, bool) {
	c.mu.Lock()
	el, ok := c.entries[k]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	e := el.Value.(*cacheEntry)
	if !now.Before(e.expires) {
		c.removeLocked(el)
		c.mu.Unlock()
		return nil, false
	}
	c.lru.MoveToFront(el)
	msg, expires := e.msg, e.expires
	c.mu.Unlock()

	m := msg.Copy()
	capTTL(m, uint32(expires.Sub(now)/time.Second))
	return m, true
}

// put stores m under k if m is cacheable, evicting the least recently used
// entries beyond the size limit. The cache keeps m; the caller must not
// modify it afterwards.
func (c *cache) put(k cacheKey, m *dns.Msg, now time.Time) {
	ttl, ok := cacheTTL(m)
	if !ok {
		return
	}
	e := &cacheEntry{key: k, msg: m, expires: now.Add(ttl)}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[k]; ok {
		el.Value = e
		c.lru.MoveToFront(el)
		return
	}
	c.entries[k] = c.lru.PushFront(e)
	for c.lru.Len() > c.max {
		c.removeLocked(c.lru.Back())
	}
}

func (c *cache) removeLocked(el *list.Element) {
	delete(c.entries, el.Value.(*cacheEntry).key)
	c.lru.Remove(el)
}

func (c *cache) flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.entries)
	c.lru.Init()
}

func (c *cache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}

// cacheTTL returns how long m may be cached: the smallest answer TTL clamped
// to 30 s..1 h, or 30 s for NXDOMAIN and empty answers. Other replies and
// truncated ones are not cached.
func cacheTTL(m *dns.Msg) (time.Duration, bool) {
	if m.Truncated {
		return 0, false
	}
	switch {
	case m.Rcode == dns.RcodeNameError:
		return negativeTTL, true
	case m.Rcode != dns.RcodeSuccess:
		return 0, false
	case len(m.Answer) == 0:
		return negativeTTL, true
	}
	minTTL := m.Answer[0].Header().Ttl
	for _, rr := range m.Answer[1:] {
		minTTL = min(minTTL, rr.Header().Ttl)
	}
	return min(max(time.Duration(minTTL)*time.Second, minCacheTTL), maxCacheTTL), true
}

// capTTL lowers every record TTL in m to at most limit seconds. OPT records
// are skipped: their TTL field carries EDNS flags.
func capTTL(m *dns.Msg, limit uint32) {
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			if h := rr.Header(); h.Rrtype != dns.TypeOPT && h.Ttl > limit {
				h.Ttl = limit
			}
		}
	}
}
