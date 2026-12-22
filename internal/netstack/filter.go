package netstack

import (
	"net/netip"
	"slices"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// verdict is what the pre-stack filter decides for one packet from the TUN.
type verdict uint8

const (
	verdictInject       verdict = iota // hand to gVisor
	verdictIPv6                        // drop: IPv6 never enters the stack (spec 6.10)
	verdictMalformed                   // drop: not a valid IPv4 packet
	verdictNotFromTun                  // drop: source is not the TUN address (spec 7)
	verdictLoop                        // drop: source is a source adapter's address, a routing loop (spec 7)
	verdictMulticast                   // drop: multicast or broadcast destination (spec 6.9)
	verdictICMPEcho                    // to Handlers.ICMPEcho (spec 6.11)
	verdictICMPOther                   // drop: any other ICMP
	verdictICMPFragment                // to the reassembler, then checked as ICMP
)

func (v verdict) String() string {
	switch v {
	case verdictInject:
		return "inject"
	case verdictIPv6:
		return "ipv6"
	case verdictMalformed:
		return "malformed"
	case verdictNotFromTun:
		return "not-from-tun"
	case verdictLoop:
		return "loop"
	case verdictMulticast:
		return "multicast"
	case verdictICMPEcho:
		return "icmp-echo"
	case verdictICMPOther:
		return "icmp-other"
	case verdictICMPFragment:
		return "icmp-fragment"
	}
	return "unknown"
}

// filter is the check every packet from the TUN passes before gVisor.
type filter struct {
	tun       netip.Addr
	bcast     netip.Addr // broadcast address of the TUN /30
	linkAddrs func() []netip.Addr
}

// newFilter builds the filter for TUN address tun. The TUN subnet is always
// a /30 (spec 6.9), so its broadcast address is derived from tun.
func newFilter(tun netip.Addr, linkAddrs func() []netip.Addr) *filter {
	b := netip.PrefixFrom(tun, 30).Masked().Addr().As4()
	b[3] |= 3
	return &filter{tun: tun, bcast: netip.AddrFrom4(b), linkAddrs: linkAddrs}
}

// classify returns the verdict for pkt and, for IPv4 packets with a readable
// header, the source address.
func (f *filter) classify(pkt []byte) (verdict, netip.Addr) {
	if len(pkt) == 0 {
		return verdictMalformed, netip.Addr{}
	}
	switch header.IPVersion(pkt) {
	case header.IPv4Version:
	case header.IPv6Version:
		return verdictIPv6, netip.Addr{}
	default:
		return verdictMalformed, netip.Addr{}
	}
	ip := header.IPv4(pkt)
	if !ip.IsValid(len(pkt)) || !ip.IsChecksumValid() {
		return verdictMalformed, netip.Addr{}
	}
	src := netip.AddrFrom4([4]byte(pkt[12:16]))
	dst := netip.AddrFrom4([4]byte(pkt[16:20]))

	if src != f.tun {
		if f.linkAddrs != nil && slices.Contains(f.linkAddrs(), src) {
			return verdictLoop, src
		}
		return verdictNotFromTun, src
	}
	if dst.IsMulticast() || dst == f.bcast || dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return verdictMulticast, src
	}
	if ip.Protocol() == uint8(header.ICMPv4ProtocolNumber) {
		// ICMP never enters gVisor, so its fragments are reassembled by the
		// stack and the whole datagram goes through icmpVerdict.
		if ip.More() || ip.FragmentOffset() != 0 {
			return verdictICMPFragment, src
		}
		return icmpVerdict(ip), src
	}
	return verdictInject, src
}

// icmpVerdict checks an unfragmented IPv4 ICMP packet with a valid header.
func icmpVerdict(ip header.IPv4) verdict {
	msg := ip[ip.HeaderLength():ip.TotalLength()]
	if len(msg) < header.ICMPv4MinimumSize {
		return verdictMalformed
	}
	if header.ICMPv4(msg).Type() == header.ICMPv4Echo {
		return verdictICMPEcho
	}
	return verdictICMPOther
}
