package names

import (
	"container/heap"
	"time"
)

// item is one entry of an expiring set.
type item[K comparable, V any] struct {
	key     K
	val     V
	expires time.Time
	seq     uint64 // insertion order, refreshed on re-add; larger is newer

	heapIdx    int
	prev, next *item[K, V] // age list, oldest first
}

func (it *item[K, V]) alive(now time.Time) bool { return now.Before(it.expires) }

// expiring is a bounded map whose entries expire. When full it evicts an
// expired entry first, else the least recently added one. Adding an existing
// key refreshes its value, expiry and age. It is not safe for concurrent use.
type expiring[K comparable, V any] struct {
	items    map[K]*item[K, V]
	byExpiry expiryHeap[K, V]
	oldest   *item[K, V]
	newest   *item[K, V]
	seq      uint64
	onRemove func(*item[K, V])
}

func newExpiring[K comparable, V any](onRemove func(*item[K, V])) *expiring[K, V] {
	return &expiring[K, V]{items: make(map[K]*item[K, V]), onRemove: onRemove}
}

func (e *expiring[K, V]) len() int { return len(e.items) }

// get returns the live entry for key.
func (e *expiring[K, V]) get(key K, now time.Time) (*item[K, V], bool) {
	it, ok := e.items[key]
	if !ok || !it.alive(now) {
		return nil, false
	}
	return it, true
}

// put inserts or refreshes key and returns its entry and whether it is new.
// The set never grows beyond max entries.
func (e *expiring[K, V]) put(key K, val V, expires, now time.Time, max int) (*item[K, V], bool) {
	e.seq++
	if it, ok := e.items[key]; ok {
		it.val = val
		it.expires = expires
		it.seq = e.seq
		heap.Fix(&e.byExpiry, it.heapIdx)
		e.unlink(it)
		e.pushNewest(it)
		return it, false
	}
	for len(e.items) >= max && len(e.items) > 0 {
		victim := e.oldest
		if top := e.byExpiry[0]; !top.alive(now) {
			victim = top
		}
		e.remove(victim)
	}
	it := &item[K, V]{key: key, val: val, expires: expires, seq: e.seq}
	e.items[key] = it
	heap.Push(&e.byExpiry, it)
	e.pushNewest(it)
	return it, true
}

// prune removes every expired entry.
func (e *expiring[K, V]) prune(now time.Time) {
	for len(e.byExpiry) > 0 && !e.byExpiry[0].alive(now) {
		e.remove(e.byExpiry[0])
	}
}

func (e *expiring[K, V]) remove(it *item[K, V]) {
	heap.Remove(&e.byExpiry, it.heapIdx)
	e.unlink(it)
	delete(e.items, it.key)
	if e.onRemove != nil {
		e.onRemove(it)
	}
}

func (e *expiring[K, V]) pushNewest(it *item[K, V]) {
	it.prev, it.next = e.newest, nil
	if e.newest != nil {
		e.newest.next = it
	} else {
		e.oldest = it
	}
	e.newest = it
}

func (e *expiring[K, V]) unlink(it *item[K, V]) {
	if it.prev != nil {
		it.prev.next = it.next
	} else {
		e.oldest = it.next
	}
	if it.next != nil {
		it.next.prev = it.prev
	} else {
		e.newest = it.prev
	}
	it.prev, it.next = nil, nil
}

// expiryHeap is a min-heap of entries by expiry time.
type expiryHeap[K comparable, V any] []*item[K, V]

func (h expiryHeap[K, V]) Len() int           { return len(h) }
func (h expiryHeap[K, V]) Less(i, j int) bool { return h[i].expires.Before(h[j].expires) }
func (h expiryHeap[K, V]) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIdx = i
	h[j].heapIdx = j
}

func (h *expiryHeap[K, V]) Push(x any) {
	it := x.(*item[K, V])
	it.heapIdx = len(*h)
	*h = append(*h, it)
}

func (h *expiryHeap[K, V]) Pop() any {
	old := *h
	it := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	it.heapIdx = -1
	return it
}
