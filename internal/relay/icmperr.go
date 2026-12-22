package relay

import (
	"encoding/binary"
	"net/netip"
)

const (
	ipv4HeaderLen = 20
	udpHeaderLen  = 8
	icmpHeaderLen = 8
	// maxICMPError is the largest ICMP error packet (RFC 1812 4.3.2.3: as
	// much of the original datagram as fits in 576 bytes).
	maxICMPError = 576

	protoICMP = 1
	protoUDP  = 17

	icmpDstUnreachable = 3
	icmpPortUnreach    = 3

	icmpTTL = 64
)

// icmpPortUnreachable builds an IPv4 ICMP port unreachable packet from remote
// to app (spec 6.8). It quotes a synthetic datagram app -> remote carrying
// data: its IPv4 header, UDP header and as much of data as fits in 576
// bytes. Windows matches the quoted headers to the app's socket and fails its
// next receive with WSAECONNRESET. Every checksum is filled in; the quoted
// length fields describe the whole synthetic datagram.
func icmpPortUnreachable(app, remote netip.AddrPort, data []byte) []byte {
	appIP, remoteIP := app.Addr().Unmap().As4(), remote.Addr().Unmap().As4()

	// The synthetic datagram the app "sent".
	dgram := make([]byte, ipv4HeaderLen+udpHeaderLen+len(data))
	putIPv4Header(dgram, len(dgram), protoUDP, appIP, remoteIP)
	udp := dgram[ipv4HeaderLen:]
	binary.BigEndian.PutUint16(udp[0:], app.Port())
	binary.BigEndian.PutUint16(udp[2:], remote.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[udpHeaderLen:], data)
	binary.BigEndian.PutUint16(udp[6:], udpChecksum(appIP, remoteIP, udp))

	quoted := dgram[:min(len(dgram), maxICMPError-ipv4HeaderLen-icmpHeaderLen)]
	pkt := make([]byte, ipv4HeaderLen+icmpHeaderLen+len(quoted))
	putIPv4Header(pkt, len(pkt), protoICMP, remoteIP, appIP)
	msg := pkt[ipv4HeaderLen:]
	msg[0], msg[1] = icmpDstUnreachable, icmpPortUnreach
	copy(msg[icmpHeaderLen:], quoted)
	binary.BigEndian.PutUint16(msg[2:], ^onesSum(0, msg))
	return pkt
}

// putIPv4Header writes a 20-byte IPv4 header (no options, DF clear) with its
// checksum into b.
func putIPv4Header(b []byte, total int, proto uint8, src, dst [4]byte) {
	h := b[:ipv4HeaderLen]
	clear(h)
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:], uint16(total))
	h[8] = icmpTTL
	h[9] = proto
	copy(h[12:16], src[:])
	copy(h[16:20], dst[:])
	binary.BigEndian.PutUint16(h[10:], ^onesSum(0, h))
}

// udpChecksum computes the UDP checksum of seg (header with a zero checksum
// field, plus payload) over the IPv4 pseudo-header. A result of 0 is sent as
// 0xffff (RFC 768).
func udpChecksum(src, dst [4]byte, seg []byte) uint16 {
	var pseudo [12]byte
	copy(pseudo[0:4], src[:])
	copy(pseudo[4:8], dst[:])
	pseudo[9] = protoUDP
	binary.BigEndian.PutUint16(pseudo[10:], uint16(len(seg)))
	sum := ^onesSum(onesSum(0, pseudo[:]), seg)
	if sum == 0 {
		sum = 0xffff
	}
	return sum
}

// onesSum adds b to the 16-bit one's complement sum acc.
func onesSum(acc uint16, b []byte) uint16 {
	s := uint32(acc)
	for len(b) >= 2 {
		s += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return uint16(s)
}
