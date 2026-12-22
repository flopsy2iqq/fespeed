package netstack

import (
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

var (
	tunAddr  = netip.MustParseAddr("172.19.0.1")
	linkAddr = netip.MustParseAddr("192.168.1.10")
	appUDP   = netip.AddrPortFrom(tunAddr, 5000)
)

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func TestFilterClassify(t *testing.T) {
	f := newFilter(tunAddr, func() []netip.Addr { return []netip.Addr{linkAddr} })

	badChecksum := udpPacket(appUDP, ap("1.1.1.1:53"), []byte("q"))
	badChecksum[10] ^= 0xff

	truncated := udpPacket(appUDP, ap("1.1.1.1:53"), []byte("hello"))
	truncated = truncated[:len(truncated)-2]

	bigEcho := icmpPacket(tunAddr, netip.MustParseAddr("8.8.8.8"), header.ICMPv4Echo, make([]byte, 2000))
	echoFrags := splitIPv4(bigEcho, 1500)
	foreignFrag := ipFragment(icmpPacket(netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("8.8.8.8"), header.ICMPv4Echo, make([]byte, 2000)), 0, 1480, true)
	udpFrag := ipFragment(udpPacket(appUDP, ap("1.1.1.1:53"), make([]byte, 2000)), 0, 1480, true)

	tests := []struct {
		name string
		pkt  []byte
		want verdict
	}{
		{"udp to the internet", udpPacket(appUDP, ap("1.1.1.1:53"), []byte("q")), verdictInject},
		{"tcp syn", tcpPacket(netip.AddrPortFrom(tunAddr, 40000), ap("1.2.3.4:80"), 1, 0, header.TCPFlagSyn, nil), verdictInject},
		{"other protocol", ipv4Packet(tunAddr, netip.MustParseAddr("5.6.7.8"), 47, []byte{0, 0, 8, 0}), verdictInject},
		{"ipv6", ipv6Packet(), verdictIPv6},
		{"empty", nil, verdictMalformed},
		{"unknown version", append([]byte{0x55}, make([]byte, 19)...), verdictMalformed},
		{"short ipv4", []byte{0x45, 0, 0}, verdictMalformed},
		{"total length beyond packet", truncated, verdictMalformed},
		{"bad header checksum", badChecksum, verdictMalformed},
		{"wrong source", udpPacket(ap("10.0.0.5:5000"), ap("1.1.1.1:53"), nil), verdictNotFromTun},
		{"loop source", udpPacket(netip.AddrPortFrom(linkAddr, 5000), ap("1.1.1.1:53"), nil), verdictLoop},
		{"multicast", udpPacket(appUDP, ap("224.0.0.251:5353"), nil), verdictMulticast},
		{"limited broadcast", udpPacket(appUDP, ap("255.255.255.255:67"), nil), verdictMulticast},
		{"subnet broadcast", udpPacket(appUDP, ap("172.19.0.3:137"), nil), verdictMulticast},
		{"icmp echo", icmpPacket(tunAddr, netip.MustParseAddr("8.8.8.8"), header.ICMPv4Echo, []byte("abc")), verdictICMPEcho},
		{"icmp unreachable", icmpPacket(tunAddr, netip.MustParseAddr("8.8.8.8"), header.ICMPv4DstUnreachable, nil), verdictICMPOther},
		{"icmp first fragment", echoFrags[0], verdictICMPFragment},
		{"icmp last fragment", echoFrags[1], verdictICMPFragment},
		{"icmp fragment from a wrong source", foreignFrag, verdictNotFromTun},
		{"udp fragment", udpFrag, verdictInject},
		{"icmp too short", ipv4Packet(tunAddr, netip.MustParseAddr("8.8.8.8"), header.ICMPv4ProtocolNumber, []byte{8, 0, 0}), verdictMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := f.classify(tt.pkt)
			if got != tt.want {
				t.Fatalf("classify = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestFilterReportsSource(t *testing.T) {
	f := newFilter(tunAddr, func() []netip.Addr { return []netip.Addr{linkAddr} })
	v, src := f.classify(udpPacket(netip.AddrPortFrom(linkAddr, 1), ap("1.1.1.1:53"), nil))
	if v != verdictLoop || src != linkAddr {
		t.Fatalf("classify = %v, %v", v, src)
	}
}

func TestFilterWithoutLinkAddrs(t *testing.T) {
	f := newFilter(tunAddr, nil)
	if v, _ := f.classify(udpPacket(netip.AddrPortFrom(linkAddr, 1), ap("1.1.1.1:53"), nil)); v != verdictNotFromTun {
		t.Fatalf("classify = %v, want not-from-tun", v)
	}
}

func TestFilterBroadcastFollowsTunAddr(t *testing.T) {
	f := newFilter(netip.MustParseAddr("10.255.255.249"), nil)
	app := ap("10.255.255.249:5000")
	if v, _ := f.classify(udpPacket(app, ap("10.255.255.251:137"), nil)); v != verdictMulticast {
		t.Fatalf("subnet broadcast: classify = %v", v)
	}
	if v, _ := f.classify(udpPacket(app, ap("172.19.0.3:137"), nil)); v != verdictInject {
		t.Fatalf("other subnet: classify = %v", v)
	}
}
