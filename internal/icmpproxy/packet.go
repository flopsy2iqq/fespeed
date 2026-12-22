package icmpproxy

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	ipv4HeaderLen = 20
	icmpHeaderLen = 8
	protoICMP     = 1

	icmpTypeEchoReply    = 0
	icmpTypeEchoRequest  = 8
	icmpTypeTimeExceeded = 11

	// replyTTL is the TTL of generated packets when the real one is unknown.
	replyTTL = 64
)

var (
	errTooShort     = errors.New("icmpproxy: packet too short")
	errNotIPv4      = errors.New("icmpproxy: not an IPv4 packet")
	errHeaderLen    = errors.New("icmpproxy: bad IPv4 header length")
	errTotalLen     = errors.New("icmpproxy: bad IPv4 total length")
	errIPChecksum   = errors.New("icmpproxy: bad IPv4 header checksum")
	errNotICMP      = errors.New("icmpproxy: not ICMP")
	errFragment     = errors.New("icmpproxy: fragmented packet")
	errICMPShort    = errors.New("icmpproxy: ICMP message too short")
	errNotEcho      = errors.New("icmpproxy: not an ICMP echo request")
	errICMPChecksum = errors.New("icmpproxy: bad ICMP checksum")
	errHop          = errors.New("icmpproxy: hop is not an IPv4 address")
)

// parsedEcho is a validated request: the IP packet trimmed to its total
// length, and the IPv4 header length.
type parsedEcho struct {
	pkt []byte
	ihl int
}

func (r parsedEcho) src() netip.Addr { return netip.AddrFrom4([4]byte(r.pkt[12:16])) }
func (r parsedEcho) dst() netip.Addr { return netip.AddrFrom4([4]byte(r.pkt[16:20])) }
func (r parsedEcho) icmp() []byte    { return r.pkt[r.ihl:] }
func (r parsedEcho) payload() []byte { return r.pkt[r.ihl+icmpHeaderLen:] }
func (r parsedEcho) ttl() uint8      { return r.pkt[8] }
func (r parsedEcho) quoted() []byte  { return r.pkt[:r.ihl+icmpHeaderLen] }
func (r parsedEcho) idSeq() []byte   { return r.icmp()[4:8] }

// parse validates an IPv4 ICMP echo request without copying it.
func parse(pkt []byte) (parsedEcho, error) {
	if len(pkt) < ipv4HeaderLen {
		return parsedEcho{}, errTooShort
	}
	if pkt[0]>>4 != 4 {
		return parsedEcho{}, errNotIPv4
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < ipv4HeaderLen || ihl > len(pkt) {
		return parsedEcho{}, errHeaderLen
	}
	total := int(binary.BigEndian.Uint16(pkt[2:]))
	if total < ihl || total > len(pkt) {
		return parsedEcho{}, errTotalLen
	}
	pkt = pkt[:total]
	if inetChecksum(pkt[:ihl]) != 0 {
		return parsedEcho{}, errIPChecksum
	}
	if pkt[9] != protoICMP {
		return parsedEcho{}, errNotICMP
	}
	if frag := binary.BigEndian.Uint16(pkt[6:]); frag&0x2000 != 0 || frag&0x1fff != 0 {
		return parsedEcho{}, errFragment
	}
	icmp := pkt[ihl:]
	if len(icmp) < icmpHeaderLen {
		return parsedEcho{}, errICMPShort
	}
	if icmp[0] != icmpTypeEchoRequest || icmp[1] != 0 {
		return parsedEcho{}, errNotEcho
	}
	if inetChecksum(icmp) != 0 {
		return parsedEcho{}, errICMPChecksum
	}
	return parsedEcho{pkt: pkt, ihl: ihl}, nil
}

// ParseEchoRequest validates an IPv4 ICMP echo request (header and ICMP
// checksums, no fragments) and returns its addresses, TTL and echo data (the
// bytes after the identifier and sequence number). payload aliases pkt.
func ParseEchoRequest(pkt []byte) (src, dst netip.Addr, ttl uint8, payload []byte, err error) {
	r, err := parse(pkt)
	if err != nil {
		return netip.Addr{}, netip.Addr{}, 0, nil, err
	}
	return r.src(), r.dst(), r.ttl(), r.payload(), nil
}

// BuildEchoReply answers an echo request as its destination would: a new
// packet from the request's destination to its source, ICMP type 0 with the
// same identifier, sequence number and data. IP options are not copied.
func BuildEchoReply(req []byte) ([]byte, error) {
	r, err := parse(req)
	if err != nil {
		return nil, err
	}
	icmpLen := icmpHeaderLen + len(r.payload())
	pkt := make([]byte, ipv4HeaderLen+icmpLen)
	icmp := pkt[ipv4HeaderLen:]
	icmp[0] = icmpTypeEchoReply
	copy(icmp[4:8], r.idSeq())
	copy(icmp[8:], r.payload())
	binary.BigEndian.PutUint16(icmp[2:], inetChecksum(icmp))
	putIPv4Header(pkt, r.dst(), r.src())
	return pkt, nil
}

// BuildTimeExceeded builds the ICMP time exceeded message (type 11, code 0)
// that hop sends back to the request's source, quoting the original IP
// header and the first 8 bytes of its payload, as tracert expects.
func BuildTimeExceeded(req []byte, hop netip.Addr) ([]byte, error) {
	hop = hop.Unmap()
	if !hop.Is4() {
		return nil, errHop
	}
	r, err := parse(req)
	if err != nil {
		return nil, err
	}
	quoted := r.quoted()
	pkt := make([]byte, ipv4HeaderLen+icmpHeaderLen+len(quoted))
	icmp := pkt[ipv4HeaderLen:]
	icmp[0] = icmpTypeTimeExceeded
	copy(icmp[icmpHeaderLen:], quoted)
	binary.BigEndian.PutUint16(icmp[2:], inetChecksum(icmp))
	putIPv4Header(pkt, hop, r.src())
	return pkt, nil
}

// putIPv4Header fills the first 20 bytes of pkt with an unfragmented ICMP
// header whose total length is len(pkt).
func putIPv4Header(pkt []byte, src, dst netip.Addr) {
	h := pkt[:ipv4HeaderLen]
	clear(h)
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:], uint16(len(pkt)))
	h[8] = replyTTL
	h[9] = protoICMP
	s, d := src.As4(), dst.As4()
	copy(h[12:16], s[:])
	copy(h[16:20], d[:])
	binary.BigEndian.PutUint16(h[10:], inetChecksum(h))
}

// setTTL rewrites the TTL of a packet built by this package and fixes the
// header checksum.
func setTTL(pkt []byte, ttl uint8) {
	h := pkt[:ipv4HeaderLen]
	h[8] = ttl
	h[10], h[11] = 0, 0
	binary.BigEndian.PutUint16(h[10:], inetChecksum(h))
}

// inetChecksum is the Internet checksum (RFC 1071) of b. Over data that carries
// a correct checksum field it returns 0.
func inetChecksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
