package netstack

import (
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// UDPConn is the stack side of one app 4-tuple. It implements net.Conn:
// Write sends a datagram to the app (from Dst), Read receives the app's
// datagrams. Closing it unregisters the 4-tuple; the next datagram from the
// app creates a new UDPConn.
type UDPConn struct {
	*gonet.UDPConn
	src, dst netip.AddrPort
}

// handleUDP is the forwarder callback for a datagram of a new 4-tuple. It
// runs in the read loop, so it only creates the endpoint and hands the
// connection to the handler in a new goroutine.
func (ns *Stack) handleUDP(fr *udp.ForwarderRequest) bool {
	if ns.h.UDP == nil || ns.closed.Load() {
		return false // the stack answers with ICMP port unreachable
	}
	id := fr.ID()
	src := netip.AddrPortFrom(addrFrom(id.RemoteAddress), id.RemotePort)
	dst := netip.AddrPortFrom(addrFrom(id.LocalAddress), id.LocalPort)
	var wq waiter.Queue
	ep, err := fr.CreateEndpoint(&wq)
	if err != nil {
		ns.log.Debug("netstack: create UDP endpoint", "src", src, "dst", dst, "err", err)
		return false
	}
	c := &UDPConn{UDPConn: gonet.NewUDPConn(&wq, ep), src: src, dst: dst}
	go ns.h.UDP(c)
	return true
}

// Src returns the app side.
func (c *UDPConn) Src() netip.AddrPort { return c.src }

// Dst returns the remote the app sent to.
func (c *UDPConn) Dst() netip.AddrPort { return c.dst }
