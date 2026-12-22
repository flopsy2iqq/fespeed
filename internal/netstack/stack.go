// Package netstack terminates the TUN traffic in a gVisor userspace stack
// (spec 5, 6.4, 6.11, 7), modelled on tun2socks core (MIT) but without it:
// a pre-stack filter drops IPv6, foreign sources, multicast and broadcast and
// hands ICMP echo requests to the ICMP proxy, reassembling fragmented ones
// (WriteRaw fragments what exceeds the MTU on the way back); TCP SYNs reach
// our own forwarder handler before the handshake, so the relay can dial first
// and then accept or reject; every new UDP 4-tuple becomes a connected UDPConn.
package netstack

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// Device is the TUN as seen by the stack. ReadPacket blocks until a packet
// arrives and fails once the device is closed; WritePacket must be safe for
// concurrent use and must not keep pkt after it returns (the write loop
// reuses its buffer).
type Device interface {
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) error
	MTU() int
}

// Handlers receive what the stack accepts. Nil handlers drop: a SYN gets a
// RST, a UDP datagram an ICMP port unreachable, an echo request nothing.
// ICMPEcho, like Loop, runs on the read loop and must return quickly.
type Handlers struct {
	TCP      func(r *TCPRequest) // called in its own goroutine per SYN (gVisor forwarder)
	UDP      func(c *UDPConn)    // called in its own goroutine per new 4-tuple
	ICMPEcho func(pkt []byte)    // copy of an IPv4 ICMP echo request, reassembled if it came in fragments; nil -> drop
	// Loop is called from the read loop for every packet whose source is one
	// of LinkAddrs (a routing loop, spec 7); it must return quickly.
	Loop func(src netip.Addr)
}

// Options configure the stack.
type Options struct {
	TunAddr     netip.Addr          // only packets with this source enter the stack
	LinkAddrs   func() []netip.Addr // source addresses that indicate a routing loop
	MaxInFlight int                 // TCP forwarder in-flight SYNs, default 1024
	Log         *slog.Logger
}

// Counters count the packets of the pre-stack filter. Every packet read from
// the device before Close lands in exactly one counter, except ICMP echo
// requests (handed to Handlers.ICMPEcho or dropped) which are not counted. A
// loop packet is counted in Loop only, not in NotFromTun. The fragments of an
// ICMP datagram are counted once it is reassembled, by what it turns out to
// be (none for an echo request), or given up on (ICMPOther: overlapping,
// inconsistent, over 64 KiB, evicted, or incomplete 2 s after its first
// fragment, which the next packet read notices); fragments still waiting at
// Close are not counted.
type Counters struct{ IPv6, NotFromTun, Loop, Multicast, ICMPOther, Malformed, Injected uint64 }

const (
	defaultMaxInFlight = 1024
	queueSize          = 1024
	defaultMTU         = 1500
	readBufSize        = 65535
	defaultTTL         = 64
	// closeDrain bounds how long Close waits for the RSTs of aborted
	// connections to reach the device.
	closeDrain = 200 * time.Millisecond
	// closeWait bounds how long Close waits for gVisor goroutines.
	closeWait = 2 * time.Second
)

// errClosed is returned by calls on a closed stack.
var errClosed = fmt.Errorf("netstack: %w", net.ErrClosed)

// Stack is a gVisor stack bound to one Device.
type Stack struct {
	dev         Device
	h           Handlers
	log         *slog.Logger
	filter      *filter
	maxInFlight int
	mtu         int // of the device; WriteRaw fragments longer packets

	reasm *reassembler     // ICMP fragments; read loop only
	now   func() time.Time // clock of the reassembler
	ipID  atomic.Uint32    // identification for packets WriteRaw fragments

	stack *stack.Stack
	ep    *channel.Endpoint

	ipv6, notFromTun, loop, multicast, icmpOther, malformed, injected atomic.Uint64

	closed    atomic.Bool
	mu        sync.Mutex
	running   bool
	cancel    context.CancelFunc // of the running Run; guarded by mu
	writeDone chan struct{}      // closed when the write loop ends; guarded by mu
	closeOnce sync.Once
}

// New builds a gVisor stack (ipv4, ipv6, tcp, udp, icmp4 protocols) with a
// channel.Endpoint (queue 1024, MTU from dev), one NIC with promiscuous mode
// and spoofing on, a default IPv4 route, TCP SACK enabled, our own
// tcp.Forwarder (rcvWnd 0, MaxInFlight) and a udp.Forwarder.
func New(dev Device, h Handlers, o Options) (*Stack, error) {
	if dev == nil {
		return nil, errors.New("netstack: no device")
	}
	if !o.TunAddr.Is4() {
		return nil, fmt.Errorf("netstack: TUN address %v is not IPv4", o.TunAddr)
	}
	ns := &Stack{
		dev:         dev,
		h:           h,
		log:         o.Log,
		filter:      newFilter(o.TunAddr, o.LinkAddrs),
		maxInFlight: o.MaxInFlight,
		reasm:       newReassembler(),
		now:         time.Now,
	}
	if ns.log == nil {
		ns.log = slog.Default()
	}
	if ns.maxInFlight <= 0 {
		ns.maxInFlight = defaultMaxInFlight
	}
	mtu := dev.MTU()
	if mtu <= 0 {
		mtu = defaultMTU
	}
	ns.mtu = mtu

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	ns.stack = s
	if err := ns.setup(uint32(mtu)); err != nil {
		s.Destroy()
		return nil, err
	}
	return ns, nil
}

// setup configures protocols, installs the transport handlers and creates
// the NIC. Handlers go in before the NIC so no packet is dispatched without
// them.
func (ns *Stack) setup(mtu uint32) error {
	s := ns.stack
	ttl := tcpip.DefaultTTLOption(defaultTTL)
	if err := s.SetNetworkProtocolOption(ipv4.ProtocolNumber, &ttl); err != nil {
		return fmt.Errorf("netstack: set IPv4 TTL: %s", err)
	}
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return fmt.Errorf("netstack: enable TCP SACK: %s", err)
	}
	noDelay := tcpip.TCPDelayEnabled(false)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &noDelay); err != nil {
		return fmt.Errorf("netstack: disable TCP delay: %s", err)
	}
	recovery := tcpip.TCPRACKLossDetection
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &recovery); err != nil {
		return fmt.Errorf("netstack: set TCP recovery: %s", err)
	}

	tcpFwd := tcp.NewForwarder(s, 0, ns.maxInFlight, ns.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	udpFwd := udp.NewForwarder(s, ns.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)
	// ICMP never reaches gVisor (the filter takes it), but should any slip
	// through, swallow it: the stack must never answer a ping itself.
	s.SetTransportProtocolHandler(icmp.ProtocolNumber4, func(stack.TransportEndpointID, *stack.PacketBuffer) bool { return true })

	ns.ep = channel.New(queueSize, mtu, "")
	nicID := s.NextNICID()
	if err := s.CreateNICWithOptions(nicID, ns.ep, stack.NICOptions{}); err != nil {
		return fmt.Errorf("netstack: create NIC: %s", err)
	}
	// Promiscuous mode accepts packets for any destination; spoofing lets
	// replies leave from those addresses.
	if err := s.SetPromiscuousMode(nicID, true); err != nil {
		return fmt.Errorf("netstack: set promiscuous mode: %s", err)
	}
	if err := s.SetSpoofing(nicID, true); err != nil {
		return fmt.Errorf("netstack: set spoofing: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})
	return nil
}

// Run starts two loops: device -> filter -> InjectInbound, and
// endpoint.ReadContext -> device. It returns nil when ctx is cancelled or
// Close is called, and the device error when reading fails. A read blocked in
// the device ends only when the device is closed. Run may be called once.
func (ns *Stack) Run(ctx context.Context) error {
	ns.mu.Lock()
	if ns.closed.Load() {
		ns.mu.Unlock()
		return errClosed
	}
	if ns.running {
		ns.mu.Unlock()
		return errors.New("netstack: Run called twice")
	}
	ns.running = true
	ctx, cancel := context.WithCancel(ctx)
	ns.cancel = cancel
	writeDone := make(chan struct{})
	ns.writeDone = writeDone
	ns.mu.Unlock()
	defer cancel()

	readErr := make(chan error, 1)
	go func() { readErr <- ns.readLoop(ctx) }()
	go func() {
		defer close(writeDone)
		ns.writeLoop(ctx)
	}()

	var err error
	select {
	case <-ctx.Done():
	case err = <-readErr:
	}
	cancel()
	<-writeDone
	if err != nil && !ns.closed.Load() {
		return fmt.Errorf("netstack: read device: %w", err)
	}
	return nil
}

// readLoop reads packets from the device and filters them. Once Close has
// started, packets are dropped but the loop keeps going: ending it would end
// Run and with it the write loop that still has to deliver the RSTs of the
// aborted connections. Close cancels ctx when they are out.
func (ns *Stack) readLoop(ctx context.Context) error {
	buf := make([]byte, readBufSize)
	for {
		n, err := ns.dev.ReadPacket(buf)
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		if ns.closed.Load() {
			continue
		}
		ns.handlePacket(buf[:n])
	}
}

// handlePacket applies the filter to one packet from the device.
func (ns *Stack) handlePacket(pkt []byte) {
	v, src := ns.filter.classify(pkt)
	if v != verdictICMPFragment && ns.reasm.pending() > 0 {
		// Give up on stalled datagrams even when no more fragments come.
		ns.icmpOther.Add(uint64(ns.reasm.expire(ns.now())))
	}
	switch v {
	case verdictInject:
		ns.injected.Add(1)
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
		ns.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
		pkb.DecRef()
	case verdictIPv6:
		ns.ipv6.Add(1)
	case verdictMalformed:
		ns.malformed.Add(1)
	case verdictNotFromTun:
		ns.notFromTun.Add(1)
	case verdictLoop:
		ns.loop.Add(1)
		if ns.h.Loop != nil {
			ns.h.Loop(src)
		}
	case verdictMulticast:
		ns.multicast.Add(1)
	case verdictICMPEcho:
		if ns.h.ICMPEcho != nil {
			ns.h.ICMPEcho(bytes.Clone(pkt))
		}
	case verdictICMPOther:
		ns.icmpOther.Add(1)
	case verdictICMPFragment:
		ns.handleFragment(pkt)
	}
}

// handleFragment feeds one ICMP fragment to the reassembler and checks the
// datagram it completes like an unfragmented ICMP packet. The fragments never
// reach gVisor.
func (ns *Stack) handleFragment(pkt []byte) {
	whole, frags, dropped := ns.reasm.add(pkt, ns.now())
	ns.icmpOther.Add(uint64(dropped))
	if whole == nil {
		return
	}
	switch icmpVerdict(header.IPv4(whole)) {
	case verdictICMPEcho:
		if ns.h.ICMPEcho != nil {
			ns.h.ICMPEcho(whole) // a new buffer: already the handler's copy
		}
	case verdictMalformed:
		ns.malformed.Add(uint64(frags))
	default:
		ns.icmpOther.Add(uint64(frags))
	}
}

// writeLoop moves packets from the stack to the device.
func (ns *Stack) writeLoop(ctx context.Context) {
	var out []byte
	for {
		pkt := ns.ep.ReadContext(ctx)
		if pkt == nil {
			return // cancelled or endpoint closed
		}
		out = out[:0]
		for _, s := range pkt.AsSlices() {
			out = append(out, s...)
		}
		pkt.DecRef()
		if err := ns.dev.WritePacket(out); err != nil && !ns.closed.Load() {
			ns.log.Debug("netstack: write to device failed", "err", err)
		}
	}
}

// WriteRaw sends an IPv4 packet towards the apps (to the device). A packet
// longer than the device MTU, such as the reply to a large ping, is written
// as IPv4 fragments that fit it (see writeFragments).
func (ns *Stack) WriteRaw(pkt []byte) error {
	if ns.closed.Load() {
		return errClosed
	}
	if len(pkt) <= ns.mtu {
		return ns.dev.WritePacket(pkt)
	}
	return writeFragments(pkt, ns.mtu, ns.nextIPID, ns.dev.WritePacket)
}

// nextIPID returns a non-zero IPv4 identification for a fragmented packet.
func (ns *Stack) nextIPID() uint16 {
	for {
		if id := uint16(ns.ipID.Add(1)); id != 0 {
			return id
		}
	}
}

// Counters returns the filter counters.
func (ns *Stack) Counters() Counters {
	return Counters{
		IPv6:       ns.ipv6.Load(),
		NotFromTun: ns.notFromTun.Load(),
		Loop:       ns.loop.Load(),
		Multicast:  ns.multicast.Load(),
		ICMPOther:  ns.icmpOther.Load(),
		Malformed:  ns.malformed.Load(),
		Injected:   ns.injected.Load(),
	}
}

// Close aborts every connection (the apps get a RST while Run still writes
// to the device), stops Run and releases the stack. It is safe to call more
// than once and does not close the device.
func (ns *Stack) Close() {
	ns.closeOnce.Do(func() {
		ns.closed.Store(true)
		ns.stack.Close() // aborts registered endpoints: RSTs land in the queue

		ns.mu.Lock()
		cancel, writeDone := ns.cancel, ns.writeDone
		ns.mu.Unlock()
		if cancel != nil {
			deadline := time.Now().Add(closeDrain)
			for ns.ep.NumQueued() > 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			cancel()
			<-writeDone
		}
		ns.ep.Close()

		waited := make(chan struct{})
		go func() {
			ns.stack.Wait()
			close(waited)
		}()
		select {
		case <-waited:
		case <-time.After(closeWait):
			ns.log.Debug("netstack: stack goroutines still running after close")
		}
	})
}

// addrFrom converts a gVisor address to netip.
func addrFrom(a tcpip.Address) netip.Addr {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return ip.Unmap()
}
