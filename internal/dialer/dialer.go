// Package dialer opens TCP and UDP sockets through one chosen source: every
// socket is bound to the source's IPv4 address and pinned to its interface
// with IP_UNICAST_IF (spec 5.2, 6.4). It never opens an unbound socket. It
// also races connection attempts across sources (DialHedged) and classifies
// connect failures.
package dialer

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// IPUnicastIF is the Windows socket option number of IP_UNICAST_IF (level
// IPPROTO_IP) and IPV6_UNICAST_IF (level IPPROTO_IPV6).
const IPUnicastIF = 31

// Link holds what the dialer needs to send through one source.
type Link struct {
	ID      model.LinkID
	IPv4    netip.Addr
	IfIndex uint32
}

// bound reports whether l carries a usable binding.
func (l Link) bound() bool {
	return l.IPv4.Is4() && l.IfIndex != 0
}

func (l Link) check() error {
	if !l.bound() {
		return fmt.Errorf("dialer: link %s (%v, ifindex %d): %w", l.ID, l.IPv4, l.IfIndex, errNoBinding)
	}
	return nil
}

func checkDst(dst netip.AddrPort) (netip.AddrPort, error) {
	a := dst.Addr().Unmap()
	if !a.Is4() {
		return netip.AddrPort{}, fmt.Errorf("dialer: destination %v is not IPv4", dst)
	}
	return netip.AddrPortFrom(a, dst.Port()), nil
}

// DialTCP binds the local address l.IPv4:0, sets IP_UNICAST_IF, connects to
// dst; ctx bounds it.
func DialTCP(ctx context.Context, l Link, dst netip.AddrPort) (*net.TCPConn, error) {
	if err := l.check(); err != nil {
		return nil, err
	}
	dst, err := checkDst(dst)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{
		LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(l.IPv4, 0)),
		Control:   Control(l),
	}
	c, err := d.DialContext(ctx, "tcp4", dst.String())
	if err != nil {
		return nil, fmt.Errorf("dialer: tcp %v via %s: %w", dst, l.ID, err)
	}
	return c.(*net.TCPConn), nil
}

// DialUDP returns a UDP socket bound to l.IPv4:0, pinned to the link and
// connected to dst.
func DialUDP(ctx context.Context, l Link, dst netip.AddrPort) (*net.UDPConn, error) {
	if err := l.check(); err != nil {
		return nil, err
	}
	dst, err := checkDst(dst)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{
		LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(l.IPv4, 0)),
		Control:   Control(l),
	}
	c, err := d.DialContext(ctx, "udp4", dst.String())
	if err != nil {
		return nil, fmt.Errorf("dialer: udp %v via %s: %w", dst, l.ID, err)
	}
	return c.(*net.UDPConn), nil
}

// ListenUDP returns an unconnected UDP socket bound to l.IPv4:0 and pinned
// to the link.
func ListenUDP(l Link) (*net.UDPConn, error) {
	if err := l.check(); err != nil {
		return nil, err
	}
	lc := net.ListenConfig{Control: Control(l)}
	c, err := lc.ListenPacket(context.Background(), "udp4", netip.AddrPortFrom(l.IPv4, 0).String())
	if err != nil {
		return nil, fmt.Errorf("dialer: listen udp via %s: %w", l.ID, err)
	}
	return c.(*net.UDPConn), nil
}
