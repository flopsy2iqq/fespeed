package netstack

import (
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// memDevice is an in-memory TUN: packets pushed to in are read by the stack,
// packets the stack writes appear on out.
type memDevice struct {
	in     chan []byte
	out    chan []byte
	closed chan struct{}
	once   sync.Once
	mtu    int
	// flood makes ReadPacket return an IPv6 packet (dropped by the filter)
	// whenever no other packet is waiting, like a busy TUN.
	flood atomic.Bool
}

func newMemDevice() *memDevice {
	return &memDevice{
		in:     make(chan []byte, 64),
		out:    make(chan []byte, 1024),
		closed: make(chan struct{}),
		mtu:    1500,
	}
}

func (d *memDevice) ReadPacket(buf []byte) (int, error) {
	if d.flood.Load() {
		select {
		case p := <-d.in:
			return copy(buf, p), nil
		case <-d.closed:
			return 0, os.ErrClosed
		default:
			return copy(buf, ipv6Packet()), nil
		}
	}
	select {
	case p := <-d.in:
		return copy(buf, p), nil
	case <-d.closed:
		return 0, os.ErrClosed
	}
}

func (d *memDevice) WritePacket(p []byte) error {
	select {
	case <-d.closed:
		return os.ErrClosed
	default:
	}
	cp := append([]byte(nil), p...)
	select {
	case d.out <- cp:
	default: // drop like a full ring
	}
	return nil
}

func (d *memDevice) MTU() int { return d.mtu }

func (d *memDevice) Close() { d.once.Do(func() { close(d.closed) }) }

func (d *memDevice) send(p []byte) { d.in <- p }

// next returns the next packet written by the stack that satisfies match.
func (d *memDevice) next(t *testing.T, match func(header.IPv4) bool) header.IPv4 {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case p := <-d.out:
			ip := header.IPv4(p)
			if match == nil || match(ip) {
				return ip
			}
		case <-deadline:
			t.Fatal("no matching packet from the stack")
			return nil
		}
	}
}

func addr(a netip.Addr) tcpip.Address { return tcpip.AddrFrom4(a.As4()) }

// ipv4Packet wraps payload in an IPv4 header with a valid checksum.
func ipv4Packet(src, dst netip.Addr, proto tcpip.TransportProtocolNumber, payload []byte) []byte {
	pkt := make([]byte, header.IPv4MinimumSize+len(payload))
	ip := header.IPv4(pkt)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(pkt)),
		ID:          1,
		TTL:         64,
		Protocol:    uint8(proto),
		SrcAddr:     addr(src),
		DstAddr:     addr(dst),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	copy(pkt[header.IPv4MinimumSize:], payload)
	return pkt
}

func tcpPacket(src, dst netip.AddrPort, seq, ack uint32, flags header.TCPFlags, payload []byte) []byte {
	seg := make([]byte, header.TCPMinimumSize+len(payload))
	tcp := header.TCP(seg)
	tcp.Encode(&header.TCPFields{
		SrcPort:    src.Port(),
		DstPort:    dst.Port(),
		SeqNum:     seq,
		AckNum:     ack,
		DataOffset: header.TCPMinimumSize,
		Flags:      flags,
		WindowSize: 65535,
	})
	copy(seg[header.TCPMinimumSize:], payload)
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, addr(src.Addr()), addr(dst.Addr()), uint16(len(seg)))
	xsum = checksum.Checksum(payload, xsum)
	tcp.SetChecksum(^tcp.CalculateChecksum(xsum))
	return ipv4Packet(src.Addr(), dst.Addr(), header.TCPProtocolNumber, seg)
}

func udpPacket(src, dst netip.AddrPort, payload []byte) []byte {
	seg := make([]byte, header.UDPMinimumSize+len(payload))
	udp := header.UDP(seg)
	udp.Encode(&header.UDPFields{SrcPort: src.Port(), DstPort: dst.Port(), Length: uint16(len(seg))})
	copy(seg[header.UDPMinimumSize:], payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, addr(src.Addr()), addr(dst.Addr()), uint16(len(seg)))
	xsum = checksum.Checksum(payload, xsum)
	udp.SetChecksum(^udp.CalculateChecksum(xsum))
	return ipv4Packet(src.Addr(), dst.Addr(), header.UDPProtocolNumber, seg)
}

func icmpPacket(src, dst netip.Addr, typ header.ICMPv4Type, payload []byte) []byte {
	msg := make([]byte, header.ICMPv4MinimumSize+len(payload))
	icmp := header.ICMPv4(msg)
	icmp.SetType(typ)
	icmp.SetIdent(7)
	icmp.SetSequence(1)
	copy(msg[header.ICMPv4MinimumSize:], payload)
	icmp.SetChecksum(^checksum.Checksum(msg, 0))
	return ipv4Packet(src, dst, header.ICMPv4ProtocolNumber, msg)
}

func ipv6Packet() []byte {
	pkt := make([]byte, header.IPv6MinimumSize)
	ip := header.IPv6(pkt)
	ip.Encode(&header.IPv6Fields{
		TransportProtocol: header.UDPProtocolNumber,
		HopLimit:          64,
		SrcAddr:           tcpip.AddrFrom16([16]byte{0xfd, 15: 1}),
		DstAddr:           tcpip.AddrFrom16([16]byte{0x20, 0x01, 15: 2}),
	})
	return pkt
}

// srcOf and dstOf convert the IPv4 header addresses.
func srcOf(ip header.IPv4) netip.Addr { return netip.AddrFrom4(ip.SourceAddress().As4()) }
func dstOf(ip header.IPv4) netip.Addr { return netip.AddrFrom4(ip.DestinationAddress().As4()) }

func isTCP(ip header.IPv4) bool { return ip.Protocol() == uint8(header.TCPProtocolNumber) }
func isUDP(ip header.IPv4) bool { return ip.Protocol() == uint8(header.UDPProtocolNumber) }

func checksumOf(b []byte) uint16 { return checksum.Checksum(b, 0) }
