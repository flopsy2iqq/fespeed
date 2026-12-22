package tun

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrNoSubnet is returned when every candidate /30 overlaps the machine's
// routes or addresses.
var ErrNoSubnet = errors.New("tun: every candidate subnet is in use")

// SubnetCandidates are tried in order (spec 6.9). The first host of the
// chosen /30 is the TUN address, the second the TUN DNS server.
var SubnetCandidates = []netip.Prefix{
	netip.MustParsePrefix("172.19.0.0/30"),
	netip.MustParsePrefix("10.255.255.248/30"),
	netip.MustParsePrefix("198.18.255.252/30"),
}

// minConflictBits is the shortest route prefix that counts as a conflict.
// Shorter routes (the default route, split defaults of VPNs) cover the whole
// address space and say nothing about local subnets.
const minConflictBits = 8

// PickSubnet returns the first candidate that overlaps none of the given
// prefixes. Invalid and IPv6 prefixes never overlap a candidate.
func PickSubnet(existing []netip.Prefix) (netip.Prefix, error) {
	for _, c := range SubnetCandidates {
		free := true
		for _, p := range existing {
			if p.IsValid() && p.Addr().Is4() && p.Overlaps(c) {
				free = false
				break
			}
		}
		if free {
			return c, nil
		}
	}
	return netip.Prefix{}, ErrNoSubnet
}

// subnetConflicts turns route destinations and unicast address prefixes
// (address plus on-link prefix length) into the IPv4 prefixes a TUN subnet
// must not overlap. Routes shorter than /8 are skipped, see minConflictBits.
func subnetConflicts(routes, addrs []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range routes {
		if r.IsValid() && r.Addr().Is4() && r.Bits() >= minConflictBits {
			out = append(out, r.Masked())
		}
	}
	for _, a := range addrs {
		if a.IsValid() && a.Addr().Is4() {
			out = append(out, a.Masked())
		}
	}
	return out
}

// hosts returns the first host (TUN address) and the second host (TUN DNS
// server) of an IPv4 prefix of at most /30.
func hosts(prefix netip.Prefix) (tunAddr, dnsAddr netip.Addr, err error) {
	if !prefix.IsValid() || !prefix.Addr().Is4() || prefix.Bits() > 30 {
		return netip.Addr{}, netip.Addr{}, fmt.Errorf("tun: subnet %v is not an IPv4 prefix of /30 or wider", prefix)
	}
	tunAddr = prefix.Masked().Addr().Next()
	return tunAddr, tunAddr.Next(), nil
}
