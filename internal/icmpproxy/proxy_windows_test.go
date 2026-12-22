//go:build windows

package icmpproxy

import (
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

var loopback = netip.MustParseAddr("127.0.0.1")

func TestIcmpEchoLoopback(t *testing.T) {
	h, err := openICMP()
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	res, err := h.echo(loopback, loopback, 64, testData, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if res.status != ipSuccess || res.from != loopback {
		t.Fatalf("result %+v, want success from %v", res, loopback)
	}
	// The reply TTL sits in ICMP_ECHO_REPLY.Options after the Data pointer,
	// so a wrong struct layout shows up here. Loopback replies carry the
	// Windows default TTL.
	if res.ttl != 128 {
		t.Fatalf("reply TTL %d, want the Windows default 128", res.ttl)
	}
}

func TestIcmpEchoEmptyPayload(t *testing.T) {
	h, err := openICMP()
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	res, err := h.echo(loopback, loopback, 64, nil, 2*time.Second)
	if err != nil || res.status != ipSuccess {
		t.Fatalf("result %+v, err %v", res, err)
	}
}

func TestProxyLoopbackEndToEnd(t *testing.T) {
	out := make(chan []byte, 1)
	write := func(pkt []byte) error {
		out <- append([]byte(nil), pkt...)
		return nil
	}
	source := func(dst netip.Addr) (netip.Addr, bool) { return loopback, true }
	p := New(write, source, nil)
	defer p.Close()

	p.Handle(echoRequest(appAddr, loopback, 128, 0x0100, 1, testData, nil))
	select {
	case pkt := <-out:
		icmp := checkIPv4(t, pkt, loopback, appAddr)
		if icmp.Type() != header.ICMPv4EchoReply || icmp.Sequence() != 1 {
			t.Fatalf("type %d seq %d", icmp.Type(), icmp.Sequence())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no echo reply")
	}
}
