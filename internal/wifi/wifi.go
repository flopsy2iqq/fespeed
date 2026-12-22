// Package wifi reads the state of a Wi-Fi adapter, lists the networks it can
// see and connects it to a network with a saved Windows profile (spec 6.12).
// It never enters or stores passwords.
package wifi

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// ErrNoWLAN is returned when the WLAN AutoConfig service is not running or not
// installed, so no Wi-Fi function is available.
var ErrNoWLAN = errors.New("служба автонастройки WLAN не запущена")

// scanMaxAge is how old the network list may be before Networks rescans.
const scanMaxAge = 10 * time.Second

// mergeNetworks folds the per-BSS-type/per-profile entries reported by
// Windows into one entry per SSID: the best signal, secure when any entry is,
// connected when any entry is, and the profile of the connected entry, else of
// the strongest entry that has one. Entries without an SSID are dropped. The
// result is ordered connected first, then by signal, then by SSID.
func mergeNetworks(in []model.WifiNetwork) []model.WifiNetwork {
	out := make([]model.WifiNetwork, 0, len(in))
	idx := make(map[string]int, len(in))
	// profileRank of the entry the merged ProfileName came from:
	// 2 = connected with profile, 1 = profile, 0 = none.
	var rank []int
	var rankSignal []int
	for _, n := range in {
		if n.SSID == "" {
			continue
		}
		n.SignalPct = clampPct(n.SignalPct)
		r := 0
		if n.HasProfile {
			r = 1
			if n.Connected {
				r = 2
			}
		}
		i, ok := idx[n.SSID]
		if !ok {
			idx[n.SSID] = len(out)
			if !n.HasProfile {
				n.ProfileName = ""
			}
			out = append(out, n)
			rank = append(rank, r)
			rankSignal = append(rankSignal, n.SignalPct)
			continue
		}
		m := &out[i]
		if r > rank[i] || (r == rank[i] && r > 0 && n.SignalPct > rankSignal[i]) {
			m.ProfileName = n.ProfileName
			rank[i] = r
			rankSignal[i] = n.SignalPct
		}
		m.HasProfile = m.HasProfile || n.HasProfile
		m.Connected = m.Connected || n.Connected
		m.Secure = m.Secure || n.Secure
		if n.SignalPct > m.SignalPct {
			m.SignalPct = n.SignalPct
		}
	}
	sort.SliceStable(out, func(a, b int) bool {
		x, y := out[a], out[b]
		if x.Connected != y.Connected {
			return x.Connected
		}
		if x.SignalPct != y.SignalPct {
			return x.SignalPct > y.SignalPct
		}
		return x.SSID < y.SSID
	})
	return out
}

func clampPct(v int) int {
	switch {
	case v < 0:
		return 0
	case v > 100:
		return 100
	}
	return v
}

// ssidString converts a DOT11_SSID (length + 32 raw bytes) to a string,
// replacing invalid UTF-8.
func ssidString(n uint32, b [32]byte) string {
	if n > uint32(len(b)) {
		n = uint32(len(b))
	}
	return strings.ToValidUTF8(string(b[:n]), "�")
}

// scanTracker remembers when each interface was last scanned.
type scanTracker struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// stale reports whether the network list of interface id is older than
// scanMaxAge (or was never scanned).
func (s *scanTracker) stale(id string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.last[id]
	return !ok || now.Sub(t) > scanMaxAge
}

func (s *scanTracker) mark(id string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last = make(map[string]time.Time)
	}
	s.last[id] = now
}
