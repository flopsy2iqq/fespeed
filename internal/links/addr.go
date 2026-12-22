package links

import (
	"net/netip"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// Duplicate address detection states (NL_DAD_STATE).
const (
	dadInvalid    = 0
	dadTentative  = 1
	dadDuplicate  = 2
	dadDeprecated = 3
	dadPreferred  = 4
)

// unicastAddr is one unicast address of an adapter.
type unicastAddr struct {
	Addr netip.Addr
	Bits int   // on-link prefix length
	Dad  int32 // NL_DAD_STATE
}

// pickIPv4 chooses the adapter's IPv4 address: a non-APIPA address beats an
// APIPA one, then a preferred (DAD finished) address beats the others, then
// the first wins. Invalid and duplicate addresses are never chosen.
func pickIPv4(in []unicastAddr) (netip.Addr, int) {
	best, bestBits, bestScore := netip.Addr{}, 0, -1
	for _, u := range in {
		a := u.Addr.Unmap()
		if !a.Is4() || u.Dad == dadInvalid || u.Dad == dadDuplicate {
			continue
		}
		score := 0
		if !model.IsAPIPA(a) {
			score += 2
		}
		if u.Dad == dadPreferred {
			score++
		}
		if score > bestScore {
			best, bestBits, bestScore = a, u.Bits, score
		}
	}
	return best, bestBits
}

// hasGlobalIPv6 reports whether any usable (preferred or deprecated) address
// is a global unicast IPv6 address; link-local and ULA (fc00::/7) do not count.
func hasGlobalIPv6(in []unicastAddr) bool {
	for _, u := range in {
		a := u.Addr
		if !a.Is6() || a.Is4In6() {
			continue
		}
		if u.Dad != dadPreferred && u.Dad != dadDeprecated {
			continue
		}
		if a.IsGlobalUnicast() && !a.IsPrivate() {
			return true
		}
	}
	return false
}
