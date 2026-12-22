// Package classify assigns a class to every new flow (spec 6.1): local, DNS,
// the user's process lists, P2P (by first-datagram signature or by UDP
// fan-out), sensitive (other UDP) and bulk (everything else).
package classify

import (
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

const (
	// fanoutWindow is the sliding window for counting distinct remotes.
	fanoutWindow = 60 * time.Second
	// fanoutLimit: a source that sent to more distinct remotes than this
	// within the window is P2P.
	fanoutLimit = 16
	// p2pHold is how long a source stays P2P after its last observation.
	p2pHold = 10 * time.Minute
	// sweepEvery is how often idle sources are forgotten.
	sweepEvery = time.Minute
)

// Meta describes a new flow.
type Meta struct {
	Proto     model.Proto
	Src, Dst  netip.AddrPort
	Exe       string // lower-case file name, "" when unknown
	FirstData []byte // first datagram (UDP); nil for TCP
}

type appSets struct {
	sensitive map[string]bool
	bulk      map[string]bool
}

type srcState struct {
	remotes  map[netip.Addr]time.Time // last send per remote, while not P2P
	lastSeen time.Time
	p2pUntil time.Time // zero while not P2P
}

// Classifier classifies flows. It is safe for concurrent use.
type Classifier struct {
	now  func() time.Time
	apps atomic.Pointer[appSets]

	mu        sync.Mutex
	srcs      map[netip.AddrPort]*srcState
	lastSweep time.Time
}

// New returns a classifier with empty process lists that reads time from now
// (time.Now when nil).
func New(now func() time.Time) *Classifier {
	if now == nil {
		now = time.Now
	}
	c := &Classifier{now: now, srcs: make(map[netip.AddrPort]*srcState)}
	c.apps.Store(&appSets{})
	return c
}

// SetApps replaces the process lists. Names are compared case-insensitively.
func (c *Classifier) SetApps(apps model.Apps) {
	c.apps.Store(&appSets{sensitive: exeSet(apps.Sensitive), bulk: exeSet(apps.Bulk)})
}

func exeSet(names []string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" {
			m[n] = true
		}
	}
	return m
}

// Classify returns the class of a new flow, checking in this order (first
// match wins): local destination; destination port 53; exe in the bulk list;
// exe in the sensitive list; UDP whose first datagram carries a uTP, KRPC or
// UDP-tracker signature, or whose source is P2P by fan-out; other UDP not to
// port 443 is sensitive; everything else is bulk.
func (c *Classifier) Classify(m Meta) model.FlowClass {
	if IsLocalDest(m.Dst.Addr()) {
		return model.ClassLocal
	}
	if m.Dst.Port() == 53 {
		return model.ClassDNS
	}
	if exe := strings.ToLower(m.Exe); exe != "" {
		apps := c.apps.Load()
		if apps.bulk[exe] {
			return model.ClassBulk
		}
		if apps.sensitive[exe] {
			return model.ClassSensitive
		}
	}
	if m.Proto != model.ProtoUDP {
		return model.ClassBulk
	}
	if IsUTP(m.FirstData) || IsKRPC(m.FirstData) || IsUDPTracker(m.FirstData) || c.IsP2PSource(m.Src) {
		return model.ClassP2P
	}
	if m.Dst.Port() != 443 {
		return model.ClassSensitive
	}
	return model.ClassBulk
}

// ObserveUDP records that the app socket src sent a datagram to remote. It
// counts distinct remote addresses over a sliding 60 s window; when the count
// exceeds 16 the source becomes P2P and stays so until 10 minutes after its
// last observation. It returns true only when the source has just become P2P.
func (c *Classifier) ObserveUDP(src netip.AddrPort, remote netip.Addr) (becameP2P bool) {
	src = normAddrPort(src)
	remote = remote.Unmap()
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()
	c.sweep(now)

	st := c.srcs[src]
	if st == nil {
		st = &srcState{}
		c.srcs[src] = st
	}
	st.lastSeen = now
	if now.Before(st.p2pUntil) {
		st.p2pUntil = now.Add(p2pHold)
		return false
	}
	st.p2pUntil = time.Time{}
	if st.remotes == nil {
		st.remotes = make(map[netip.Addr]time.Time)
	}
	st.remotes[remote] = now
	for r, seen := range st.remotes {
		if now.Sub(seen) >= fanoutWindow {
			delete(st.remotes, r)
		}
	}
	if len(st.remotes) <= fanoutLimit {
		return false
	}
	st.remotes = nil // no longer needed while P2P
	st.p2pUntil = now.Add(p2pHold)
	return true
}

// IsP2PSource reports whether src is currently P2P by fan-out.
func (c *Classifier) IsP2PSource(src netip.AddrPort) bool {
	src = normAddrPort(src)
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.srcs[src]
	return st != nil && now.Before(st.p2pUntil)
}

// sweep forgets sources that are neither P2P nor sent anything within the
// window. It runs at most once per sweepEvery. Callers hold c.mu.
func (c *Classifier) sweep(now time.Time) {
	if now.Sub(c.lastSweep) < sweepEvery {
		return
	}
	c.lastSweep = now
	for src, st := range c.srcs {
		if !now.Before(st.p2pUntil) && now.Sub(st.lastSeen) >= fanoutWindow {
			delete(c.srcs, src)
		}
	}
}

// trackedSources returns how many sources are remembered (for tests).
func (c *Classifier) trackedSources() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.srcs)
}

func normAddrPort(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}
