//go:build windows

package relay

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/dialer"
)

// TestRealDialerEndToEnd runs a TCP SYN and a UDP datagram from the app
// stack through the relay and the real dialer (bind + IP_UNICAST_IF on the
// loopback link) to local servers. The destination the app dialled is not
// reachable from here, so the dial goes to the local server instead.
func TestRealDialerEndToEnd(t *testing.T) {
	h := newHarness(t, nil, linkA)
	target := netip.MustParseAddrPort(startServer(t, echo))
	h.r.dial = func(ctx context.Context, _ netip.AddrPort, attempts []dialer.Attempt, budget time.Duration) (dialer.Result, error) {
		return dialer.DialHedged(ctx, target, attempts, budget)
	}
	remote := netip.MustParseAddrPort("198.51.100.7:7000")
	standIn := udpEcho(t)
	h.r.listen = func(l dialer.Link) (packetConn, error) {
		c, err := dialer.ListenUDP(l)
		if err != nil {
			return nil, err
		}
		return newRewriteSock(c, remote, standIn), nil
	}

	c := h.mustDialApp("198.51.100.7:5000")
	c.Write([]byte("hello"))
	if got := readN(t, c, 5); got != "hello" {
		t.Fatalf("tcp echo %q", got)
	}
	if f := h.d.Stats.Flows(); len(f) != 1 || f[0].Link != linkA {
		t.Fatalf("flows %+v", f)
	}

	u := h.udpApp(remote.String())
	u.Write([]byte("ping"))
	if got := readN(t, u, 4); got != "ping" {
		t.Fatalf("udp echo %q", got)
	}
	var _ net.Conn = u
}
