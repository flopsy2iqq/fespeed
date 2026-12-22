package classify

import (
	"bytes"
	"encoding/binary"
	"net/netip"
)

// localPrefixes are the destinations of the Local class (spec 6.1).
var localPrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
}

// IsLocalDest reports whether ip is in 10/8, 172.16/12, 192.168/16,
// 100.64/10 or 169.254/16. IPv4-mapped IPv6 addresses are unmapped first.
func IsLocalDest(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	for _, p := range localPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// IsUTP reports whether b starts with a uTP header (BEP 29): at least 20
// bytes, version 1 with a packet type 0-4 in the first byte, and a known
// extension type (0-4) in the second.
func IsUTP(b []byte) bool {
	if len(b) < 20 {
		return false
	}
	switch b[0] {
	case 0x01, 0x11, 0x21, 0x31, 0x41:
	default:
		return false
	}
	return b[1] <= 4
}

var krpcTypes = [][]byte{[]byte("1:y1:q"), []byte("1:y1:r"), []byte("1:y1:e")}

// IsKRPC reports whether b looks like a BitTorrent DHT message (BEP 5): a
// bencoded dictionary with a "y" key of "q", "r" or "e".
func IsKRPC(b []byte) bool {
	if len(b) == 0 || b[0] != 'd' {
		return false
	}
	for _, t := range krpcTypes {
		if bytes.Contains(b, t) {
			return true
		}
	}
	return false
}

// udpTrackerMagic is the protocol id of a UDP tracker connect request (BEP 15).
const udpTrackerMagic = 0x0000041727101980

// IsUDPTracker reports whether b is a UDP tracker connect request (BEP 15):
// at least 16 bytes starting with the big-endian magic 0x41727101980.
func IsUDPTracker(b []byte) bool {
	return len(b) >= 16 && binary.BigEndian.Uint64(b) == udpTrackerMagic
}
