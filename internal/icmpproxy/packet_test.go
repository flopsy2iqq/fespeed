package icmpproxy

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

var (
	appAddr  = netip.MustParseAddr("10.0.0.2")
	farAddr  = netip.MustParseAddr("8.8.8.8")
	hopAddr  = netip.MustParseAddr("192.168.1.1")
	testData = []byte("abcdefghijklmnopqrstuvwabcdefghi") // what Windows ping sends
)

// echoRequest builds an IPv4 ICMP echo request the way an app's stack would,
// computing checksums with gVisor's implementation as an independent oracle.
func echoRequest(src, dst netip.Addr, ttl uint8, id, seq uint16, payload, ipOptions []byte) []byte {
	ihl := header.IPv4MinimumSize + len(ipOptions)
	pkt := make([]byte, ihl+header.ICMPv4MinimumSize+len(payload))
	pkt[0] = 0x40 | byte(ihl/4)
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:], 0x4d2c) // identification
	pkt[8] = ttl
	pkt[9] = 1
	s, d := src.As4(), dst.As4()
	copy(pkt[12:16], s[:])
	copy(pkt[16:20], d[:])
	copy(pkt[20:], ipOptions)
	binary.BigEndian.PutUint16(pkt[10:], ^checksum.Checksum(pkt[:ihl], 0))

	icmp := pkt[ihl:]
	icmp[0] = 8
	binary.BigEndian.PutUint16(icmp[4:], id)
	binary.BigEndian.PutUint16(icmp[6:], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:], ^checksum.Checksum(icmp, 0))
	return pkt
}

func addrOf(b []byte) netip.Addr { return netip.AddrFrom4([4]byte(b)) }

// checkIPv4 verifies the outer header of a generated packet and returns its
// ICMP part.
func checkIPv4(t *testing.T, pkt []byte, src, dst netip.Addr) header.ICMPv4 {
	t.Helper()
	ip := header.IPv4(pkt)
	if len(pkt) < header.IPv4MinimumSize || pkt[0] != 0x45 {
		t.Fatalf("bad version/IHL byte in % x", pkt[:min(len(pkt), 20)])
	}
	if !ip.IsChecksumValid() {
		t.Fatal("IPv4 header checksum invalid")
	}
	if int(ip.TotalLength()) != len(pkt) {
		t.Fatalf("total length %d, packet %d bytes", ip.TotalLength(), len(pkt))
	}
	if ip.Protocol() != 1 {
		t.Fatalf("protocol %d, want 1", ip.Protocol())
	}
	if ip.FragmentOffset() != 0 || ip.Flags()&header.IPv4FlagMoreFragments != 0 {
		t.Fatal("generated packet is a fragment")
	}
	if got := addrOf(pkt[12:16]); got != src {
		t.Fatalf("src %v, want %v", got, src)
	}
	if got := addrOf(pkt[16:20]); got != dst {
		t.Fatalf("dst %v, want %v", got, dst)
	}
	icmp := header.ICMPv4(pkt[header.IPv4MinimumSize:])
	if checksum.Checksum(icmp, 0) != 0xffff {
		t.Fatal("ICMP checksum invalid")
	}
	return icmp
}

func TestParseEchoRequest(t *testing.T) {
	req := echoRequest(appAddr, farAddr, 3, 1, 77, testData, nil)
	src, dst, ttl, payload, err := ParseEchoRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if src != appAddr || dst != farAddr || ttl != 3 || !bytes.Equal(payload, testData) {
		t.Fatalf("got (%v, %v, %d, %q)", src, dst, ttl, payload)
	}
}

func TestParseEchoRequestWithOptionsAndPadding(t *testing.T) {
	opts := []byte{1, 1, 1, 0} // NOP NOP NOP EOL
	req := echoRequest(appAddr, farAddr, 128, 1, 2, testData, opts)
	padded := append(append([]byte(nil), req...), 0, 0, 0) // link-layer padding
	_, _, _, payload, err := ParseEchoRequest(padded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, testData) {
		t.Fatalf("payload %q, want %q", payload, testData)
	}
}

func TestParseEchoRequestEmptyPayload(t *testing.T) {
	_, _, _, payload, err := ParseEchoRequest(echoRequest(appAddr, farAddr, 64, 1, 1, nil, nil))
	if err != nil || len(payload) != 0 {
		t.Fatalf("payload %q, err %v", payload, err)
	}
}

func TestParseEchoRequestErrors(t *testing.T) {
	good := func() []byte { return echoRequest(appAddr, farAddr, 64, 1, 1, testData, nil) }
	fixIPSum := func(p []byte) {
		ihl := int(p[0]&0x0f) * 4
		p[10], p[11] = 0, 0
		binary.BigEndian.PutUint16(p[10:], ^checksum.Checksum(p[:ihl], 0))
	}
	fixICMPSum := func(p []byte) {
		icmp := p[20:]
		icmp[2], icmp[3] = 0, 0
		binary.BigEndian.PutUint16(icmp[2:], ^checksum.Checksum(icmp, 0))
	}
	cases := map[string]func() []byte{
		"empty":     func() []byte { return nil },
		"too short": func() []byte { return good()[:19] },
		"IPv6": func() []byte {
			p := good()
			p[0] = 0x65
			return p
		},
		"IHL below 5": func() []byte {
			p := good()
			p[0] = 0x44
			return p
		},
		"IHL beyond packet": func() []byte {
			p := good()[:40]
			p[0] = 0x4f
			binary.BigEndian.PutUint16(p[2:], 40)
			return p
		},
		"total length beyond packet": func() []byte {
			p := good()
			binary.BigEndian.PutUint16(p[2:], uint16(len(p)+1))
			fixIPSum(p)
			return p
		},
		"total length below header": func() []byte {
			p := good()
			binary.BigEndian.PutUint16(p[2:], 19)
			fixIPSum(p)
			return p
		},
		"bad IPv4 checksum": func() []byte {
			p := good()
			p[10] ^= 0xff
			return p
		},
		"not ICMP": func() []byte {
			p := good()
			p[9] = 17
			fixIPSum(p)
			return p
		},
		"more fragments": func() []byte {
			p := good()
			p[6] |= 0x20
			fixIPSum(p)
			return p
		},
		"fragment offset": func() []byte {
			p := good()
			p[7] = 1
			fixIPSum(p)
			return p
		},
		"ICMP too short": func() []byte {
			p := good()[:27]
			binary.BigEndian.PutUint16(p[2:], 27)
			fixIPSum(p)
			return p
		},
		"echo reply": func() []byte {
			p := good()
			p[20] = 0
			fixICMPSum(p)
			return p
		},
		"nonzero code": func() []byte {
			p := good()
			p[21] = 1
			fixICMPSum(p)
			return p
		},
		"bad ICMP checksum": func() []byte {
			p := good()
			p[len(p)-1] ^= 0xff
			return p
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, _, _, err := ParseEchoRequest(mk()); err == nil {
				t.Fatal("want error")
			}
		})
	}
}

func TestBuildEchoReply(t *testing.T) {
	req := echoRequest(appAddr, farAddr, 1, 0x0100, 0x2a, testData, nil)
	orig := append([]byte(nil), req...)
	reply, err := BuildEchoReply(req)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(req, orig) {
		t.Fatal("BuildEchoReply modified the request")
	}
	icmp := checkIPv4(t, reply, farAddr, appAddr)
	if icmp.Type() != header.ICMPv4EchoReply || icmp.Code() != 0 {
		t.Fatalf("type/code %d/%d, want 0/0", icmp.Type(), icmp.Code())
	}
	if icmp.Ident() != 0x0100 || icmp.Sequence() != 0x2a {
		t.Fatalf("id/seq %#x/%#x", icmp.Ident(), icmp.Sequence())
	}
	if !bytes.Equal(icmp.Payload(), testData) {
		t.Fatalf("payload %q", icmp.Payload())
	}
	if header.IPv4(reply).TTL() == 0 {
		t.Fatal("reply TTL is zero")
	}
}

func TestBuildEchoReplyDropsIPOptions(t *testing.T) {
	req := echoRequest(appAddr, farAddr, 64, 9, 9, testData, []byte{1, 1, 1, 0})
	reply, err := BuildEchoReply(req)
	if err != nil {
		t.Fatal(err)
	}
	icmp := checkIPv4(t, reply, farAddr, appAddr)
	if !bytes.Equal(icmp.Payload(), testData) || len(reply) != 20+8+len(testData) {
		t.Fatalf("reply %d bytes, payload %q", len(reply), icmp.Payload())
	}
}

func TestBuildEchoReplyRejectsGarbage(t *testing.T) {
	if _, err := BuildEchoReply([]byte{0x45, 0, 0}); err == nil {
		t.Fatal("want error")
	}
}

func TestBuildTimeExceeded(t *testing.T) {
	for _, opts := range [][]byte{nil, {1, 1, 1, 0}} {
		req := echoRequest(appAddr, farAddr, 1, 0x0100, 7, testData, opts)
		ihl := 20 + len(opts)
		msg, err := BuildTimeExceeded(req, hopAddr)
		if err != nil {
			t.Fatal(err)
		}
		icmp := checkIPv4(t, msg, hopAddr, appAddr)
		if icmp.Type() != header.ICMPv4TimeExceeded || icmp.Code() != header.ICMPv4TTLExceeded {
			t.Fatalf("type/code %d/%d, want 11/0", icmp.Type(), icmp.Code())
		}
		if !bytes.Equal(icmp[4:8], []byte{0, 0, 0, 0}) {
			t.Fatalf("unused field % x", icmp[4:8])
		}
		want := req[:ihl+8] // original IP header + first 8 bytes (echo header with id/seq)
		if !bytes.Equal(icmp[8:], want) {
			t.Fatalf("quoted part\n% x\nwant\n% x", []byte(icmp[8:]), want)
		}
	}
}

func TestBuildTimeExceededErrors(t *testing.T) {
	req := echoRequest(appAddr, farAddr, 1, 1, 1, testData, nil)
	if _, err := BuildTimeExceeded(req, netip.Addr{}); err == nil {
		t.Error("invalid hop: want error")
	}
	if _, err := BuildTimeExceeded(req, netip.MustParseAddr("fe80::1")); err == nil {
		t.Error("IPv6 hop: want error")
	}
	if _, err := BuildTimeExceeded(req[:10], hopAddr); err == nil {
		t.Error("garbage request: want error")
	}
	mapped := netip.AddrFrom16(hopAddr.As16())
	msg, err := BuildTimeExceeded(req, mapped)
	if err != nil {
		t.Fatalf("4in6 hop: %v", err)
	}
	checkIPv4(t, msg, hopAddr, appAddr)
}

func TestSetTTL(t *testing.T) {
	reply, err := BuildEchoReply(echoRequest(appAddr, farAddr, 64, 1, 1, testData, nil))
	if err != nil {
		t.Fatal(err)
	}
	setTTL(reply, 117)
	if header.IPv4(reply).TTL() != 117 {
		t.Fatalf("TTL %d", header.IPv4(reply).TTL())
	}
	checkIPv4(t, reply, farAddr, appAddr)
}
