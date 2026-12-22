package relay

import (
	"bytes"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func tcpipAddr(a netip.Addr) tcpip.Address { return tcpip.AddrFrom4(a.As4()) }

func TestICMPPortUnreachable(t *testing.T) {
	app := netip.MustParseAddrPort("172.19.0.1:50000")
	remote := netip.MustParseAddrPort("203.0.113.9:3478")
	data := []byte("payload!xyz")
	pkt := icmpPortUnreachable(app, remote, data)

	ip := header.IPv4(pkt)
	if !ip.IsValid(len(pkt)) || !ip.IsChecksumValid() {
		t.Fatalf("outer IPv4 header invalid: % x", pkt)
	}
	if int(ip.TotalLength()) != len(pkt) {
		t.Errorf("total length %d, packet %d", ip.TotalLength(), len(pkt))
	}
	if got := netip.AddrFrom4(ip.SourceAddress().As4()); got != remote.Addr() {
		t.Errorf("outer src %v, want %v", got, remote.Addr())
	}
	if got := netip.AddrFrom4(ip.DestinationAddress().As4()); got != app.Addr() {
		t.Errorf("outer dst %v, want %v", got, app.Addr())
	}
	if ip.Protocol() != uint8(header.ICMPv4ProtocolNumber) || ip.TTL() == 0 {
		t.Errorf("protocol %d ttl %d", ip.Protocol(), ip.TTL())
	}

	msg := header.ICMPv4(ip.Payload())
	if msg.Type() != header.ICMPv4DstUnreachable || msg.Code() != header.ICMPv4PortUnreachable {
		t.Fatalf("ICMP type %d code %d, want 3/3", msg.Type(), msg.Code())
	}
	if checksum.Checksum(msg, 0) != 0xffff {
		t.Error("ICMP checksum invalid")
	}

	quoted := msg.Payload()
	qip := header.IPv4(quoted)
	if !qip.IsValid(len(quoted)) || !qip.IsChecksumValid() {
		t.Fatalf("quoted IPv4 header invalid: % x", quoted)
	}
	if got := netip.AddrFrom4(qip.SourceAddress().As4()); got != app.Addr() {
		t.Errorf("quoted src %v, want %v", got, app.Addr())
	}
	if got := netip.AddrFrom4(qip.DestinationAddress().As4()); got != remote.Addr() {
		t.Errorf("quoted dst %v, want %v", got, remote.Addr())
	}
	if qip.Protocol() != uint8(header.UDPProtocolNumber) {
		t.Errorf("quoted protocol %d", qip.Protocol())
	}
	if int(qip.TotalLength()) != header.IPv4MinimumSize+header.UDPMinimumSize+len(data) {
		t.Errorf("quoted total length %d", qip.TotalLength())
	}
	udp := header.UDP(qip.Payload())
	if udp.SourcePort() != app.Port() || udp.DestinationPort() != remote.Port() {
		t.Errorf("quoted ports %d -> %d", udp.SourcePort(), udp.DestinationPort())
	}
	if int(udp.Length()) != header.UDPMinimumSize+len(data) {
		t.Errorf("quoted UDP length %d", udp.Length())
	}
	if !bytes.Equal(udp.Payload(), data) {
		t.Errorf("quoted payload %q", udp.Payload())
	}
	if !udp.IsChecksumValid(tcpipAddr(app.Addr()), tcpipAddr(remote.Addr()), checksum.Checksum(data, 0)) {
		t.Error("quoted UDP checksum invalid")
	}
}

func TestICMPPortUnreachableEmptyPayload(t *testing.T) {
	app := netip.MustParseAddrPort("172.19.0.1:1")
	remote := netip.MustParseAddrPort("1.2.3.4:2")
	pkt := icmpPortUnreachable(app, remote, nil)
	want := header.IPv4MinimumSize + header.ICMPv4MinimumSize + header.IPv4MinimumSize + header.UDPMinimumSize
	if len(pkt) != want {
		t.Fatalf("len %d, want %d", len(pkt), want)
	}
	ip := header.IPv4(pkt)
	if !ip.IsChecksumValid() || checksum.Checksum(ip.Payload(), 0) != 0xffff {
		t.Fatal("checksums invalid")
	}
}

func TestICMPPortUnreachableTruncatesTo576(t *testing.T) {
	app := netip.MustParseAddrPort("172.19.0.1:1000")
	remote := netip.MustParseAddrPort("1.2.3.4:2000")
	data := bytes.Repeat([]byte{0xab}, 2000)
	pkt := icmpPortUnreachable(app, remote, data)
	if len(pkt) != 576 {
		t.Fatalf("len %d, want 576 (RFC 1812 4.3.2.3)", len(pkt))
	}
	ip := header.IPv4(pkt)
	if !ip.IsValid(len(pkt)) || !ip.IsChecksumValid() || checksum.Checksum(ip.Payload(), 0) != 0xffff {
		t.Fatal("outer packet invalid")
	}
	qip := header.IPv4(header.ICMPv4(ip.Payload()).Payload())
	if int(qip.TotalLength()) != 28+len(data) || !qip.IsChecksumValid() {
		t.Errorf("quoted header: total %d, checksum ok %v", qip.TotalLength(), qip.IsChecksumValid())
	}
	if l := header.UDP(qip[header.IPv4MinimumSize:]).Length(); int(l) != 8+len(data) {
		t.Errorf("quoted UDP length %d", l)
	}
}
