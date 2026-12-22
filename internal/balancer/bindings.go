package balancer

import (
	"container/list"
	"net/netip"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

const (
	bindingTTL      = 10 * time.Minute // spec 6.5
	penaltyTTL      = 10 * time.Minute // spec 6.4, 6.5
	bindingCapacity = 16384
	penaltyCapacity = 4096
	rttCapacity     = 4096 // learned connect RTTs per (dst /24, link)
	rttWeight       = 0.25 // EWMA weight of a new connect RTT sample
)

// binding ties a site key to a link until a deadline (spec 6.5).
type binding struct {
	link  model.LinkID
	until time.Time
}

type penaltyKey struct {
	key  string
	link model.LinkID
}

type rttKey struct {
	net  netip.Prefix
	link model.LinkID
}

// lru is a bounded map that remembers the order in which entries were last
// put (or touched). When it grows past max, the least recent entry is dropped.
// Tables whose entries all live for the same TTL and are refreshed by put are
// therefore also ordered by expiry, oldest first. Not safe for concurrent use.
type lru[K comparable, V any] struct {
	max   int
	order *list.List // front = least recent
	items map[K]*list.Element
}

type lruEntry[K comparable, V any] struct {
	key K
	val V
}

func newLRU[K comparable, V any](max int) *lru[K, V] {
	return &lru[K, V]{max: max, order: list.New(), items: make(map[K]*list.Element)}
}

func (c *lru[K, V]) len() int { return len(c.items) }

// get returns the value without changing the order.
func (c *lru[K, V]) get(k K) (V, bool) {
	if e, ok := c.items[k]; ok {
		return e.Value.(*lruEntry[K, V]).val, true
	}
	var zero V
	return zero, false
}

// touch marks k as most recently used.
func (c *lru[K, V]) touch(k K) {
	if e, ok := c.items[k]; ok {
		c.order.MoveToBack(e)
	}
}

// put inserts or replaces k and marks it most recently used.
func (c *lru[K, V]) put(k K, v V) {
	if e, ok := c.items[k]; ok {
		e.Value.(*lruEntry[K, V]).val = v
		c.order.MoveToBack(e)
		return
	}
	c.items[k] = c.order.PushBack(&lruEntry[K, V]{key: k, val: v})
	for len(c.items) > c.max {
		c.removeElement(c.order.Front())
	}
}

func (c *lru[K, V]) remove(k K) {
	if e, ok := c.items[k]; ok {
		c.removeElement(e)
	}
}

// removeIf drops every entry for which fn returns true.
func (c *lru[K, V]) removeIf(fn func(K, V) bool) {
	for e := c.order.Front(); e != nil; {
		next := e.Next()
		if ent := e.Value.(*lruEntry[K, V]); fn(ent.key, ent.val) {
			c.removeElement(e)
		}
		e = next
	}
}

// popFrontWhile drops the least recent entries while fn returns true for them.
func (c *lru[K, V]) popFrontWhile(fn func(V) bool) {
	for e := c.order.Front(); e != nil && fn(e.Value.(*lruEntry[K, V]).val); e = c.order.Front() {
		c.removeElement(e)
	}
}

func (c *lru[K, V]) removeElement(e *list.Element) {
	delete(c.items, e.Value.(*lruEntry[K, V]).key)
	c.order.Remove(e)
}

// expireTables drops bindings and penalties whose time is up. Both tables
// hold entries with one fixed TTL, refreshed by put, so the oldest are first.
func (b *Balancer) expireTables(now time.Time) {
	b.bindings.popFrontWhile(func(v binding) bool { return !now.Before(v.until) })
	b.penalties.popFrontWhile(func(until time.Time) bool { return !now.Before(until) })
}

// boundLink returns the live binding of key.
func (b *Balancer) boundLink(key string, now time.Time) (model.LinkID, bool) {
	if key == "" {
		return "", false
	}
	v, ok := b.bindings.get(key)
	if !ok || !now.Before(v.until) {
		return "", false
	}
	return v.link, true
}

// bind creates or renews the binding key -> link for bindingTTL.
func (b *Balancer) bind(key string, link model.LinkID, now time.Time) {
	b.bindings.put(key, binding{link: link, until: now.Add(bindingTTL)})
}

// unbindLink drops every binding to link.
func (b *Balancer) unbindLink(link model.LinkID) {
	b.bindings.removeIf(func(_ string, v binding) bool { return v.link == link })
}

func (b *Balancer) penalized(key string, link model.LinkID, now time.Time) bool {
	until, ok := b.penalties.get(penaltyKey{key: key, link: link})
	return ok && now.Before(until)
}

// forgetLink drops all state kept for a link that disappeared.
func (b *Balancer) forgetLink(link model.LinkID) {
	b.unbindLink(link)
	b.penalties.removeIf(func(k penaltyKey, _ time.Time) bool { return k.link == link })
	b.rtt.removeIf(func(k rttKey, _ time.Duration) bool { return k.link == link })
}

// destNet is the learning unit for connect RTTs: the /24 of an IPv4
// destination (/48 for IPv6).
func destNet(dst netip.Addr) (netip.Prefix, bool) {
	if !dst.IsValid() {
		return netip.Prefix{}, false
	}
	dst = dst.Unmap()
	bits := 48
	if dst.Is4() {
		bits = 24
	}
	p, err := dst.Prefix(bits)
	return p, err == nil
}

// learnRTT folds a connect RTT into the EWMA for (dst /24, link).
func (b *Balancer) learnRTT(dst netip.Addr, link model.LinkID, rtt time.Duration) {
	p, ok := destNet(dst)
	if !ok || rtt <= 0 {
		return
	}
	k := rttKey{net: p, link: link}
	if old, ok := b.rtt.get(k); ok {
		rtt = old + time.Duration(rttWeight*float64(rtt-old))
	}
	b.rtt.put(k, rtt)
}

// learnedRTT returns the learned connect RTT for (dst /24, link), 0 if none.
func (b *Balancer) learnedRTT(dst netip.Addr, link model.LinkID) time.Duration {
	p, ok := destNet(dst)
	if !ok {
		return 0
	}
	k := rttKey{net: p, link: link}
	v, ok := b.rtt.get(k)
	if ok {
		b.rtt.touch(k)
	}
	return v
}
