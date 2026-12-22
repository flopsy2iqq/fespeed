package sysconf

import (
	"net/netip"
	"strings"
)

// Route is one IPv4 route joined with the metric of its interface.
type Route struct {
	Dest        netip.Prefix
	LUID        uint64
	RouteMetric uint32
	IfMetric    uint32
}

// total is the metric Windows compares between routes of equal prefix length.
// It is computed in 64 bits so two large metrics cannot overflow.
func (r Route) total() uint64 { return uint64(r.RouteMetric) + uint64(r.IfMetric) }

// OtherVPNTargets are the destinations whose path decides the "other-vpn"
// pause (spec 7): one foreign anycast, one Russian, one more foreign.
var OtherVPNTargets = []netip.Addr{
	netip.AddrFrom4([4]byte{1, 1, 1, 1}),
	netip.AddrFrom4([4]byte{77, 88, 8, 8}),
	netip.AddrFrom4([4]byte{8, 8, 8, 8}),
}

// PathOwner picks, for each target, the route with the longest matching
// prefix then the lowest RouteMetric+IfMetric (a managed route wins a tie),
// ignoring routes on own. A target's owner is foreign when it is not in
// managed and either its route is more specific than 0.0.0.0/0 (a full-tunnel
// VPN's /1 split) or its total metric is not higher than the lowest total
// metric of a managed 0.0.0.0/0 route, so overlay default routes with huge
// metrics (Radmin's 9256) are ignored.
//
// It returns the first foreign owner found, in target order, with
// foreign=true; otherwise the LUID that would carry traffic to the first
// target (0 when no route matches) and foreign=false.
func PathOwner(routes []Route, managed []uint64, own uint64, targets []netip.Addr) (luid uint64, foreign bool) {
	isManaged := make(map[uint64]bool, len(managed))
	for _, m := range managed {
		if m != 0 && m != own {
			isManaged[m] = true
		}
	}

	var threshold uint64
	haveThreshold := false
	for _, r := range routes {
		if r.LUID == own || !isManaged[r.LUID] || !isDefaultV4(r.Dest) {
			continue
		}
		if t := r.total(); !haveThreshold || t < threshold {
			threshold, haveThreshold = t, true
		}
	}

	var first uint64
	for i, target := range targets {
		best, ok := bestRoute(routes, own, isManaged, target)
		if !ok {
			continue
		}
		if i == 0 {
			first = best.LUID
		}
		if isManaged[best.LUID] {
			continue
		}
		// A more specific route than the default (a /1 split of a full-tunnel
		// VPN) carries the traffic whatever its metric; a /0 counts only when it
		// is not worse than the managed default routes (Radmin's 9256 is not).
		if best.Dest.Bits() > 0 || (haveThreshold && best.total() <= threshold) {
			return best.LUID, true
		}
	}
	return first, false
}

// bestRoute applies the Windows route choice for one destination: longest
// prefix, then lowest total metric; on a full tie a managed route wins.
func bestRoute(routes []Route, own uint64, isManaged map[uint64]bool, dst netip.Addr) (Route, bool) {
	var best Route
	found := false
	for _, r := range routes {
		if r.LUID == own || !r.Dest.IsValid() || !r.Dest.Contains(dst) {
			continue
		}
		if !found {
			best, found = r, true
			continue
		}
		switch {
		case r.Dest.Bits() != best.Dest.Bits():
			if r.Dest.Bits() > best.Dest.Bits() {
				best = r
			}
		case r.total() != best.total():
			if r.total() < best.total() {
				best = r
			}
		case isManaged[r.LUID] && !isManaged[best.LUID]:
			best = r
		}
	}
	return best, found
}

func isDefaultV4(p netip.Prefix) bool {
	return p.IsValid() && p.Addr().Is4() && p.Bits() == 0
}

// speedifyMatch reports whether an adapter is a connected Speedify adapter:
// its description mentions Speedify, it is up and it has an IPv4 address.
func speedifyMatch(description string, operUp bool, addrs []netip.Addr) bool {
	if !operUp || !strings.Contains(strings.ToLower(description), "speedify") {
		return false
	}
	for _, a := range addrs {
		if a.Is4() || a.Is4In6() {
			return true
		}
	}
	return false
}
