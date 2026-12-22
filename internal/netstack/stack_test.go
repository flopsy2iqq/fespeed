package netstack

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

var (
	appTCP    = ap("172.19.0.1:40000")
	remoteTCP = ap("1.2.3.4:80")
	remoteUDP = ap("8.8.8.8:53")
)

// startStack builds a stack on a memDevice and runs it until the test ends.
func startStack(t *testing.T, h Handlers, o Options) (*Stack, *memDevice) {
	t.Helper()
	dev := newMemDevice()
	if !o.TunAddr.IsValid() {
		o.TunAddr = tunAddr
	}
	s, err := New(dev, h, o)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		s.Close()
		dev.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("Run did not return")
		}
	})
	return s, dev
}

func waitFor[T any](t *testing.T, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(3 * time.Second):
		t.Fatal("timed out")
		var zero T
		return zero
	}
}

func tcpFrom(src netip.AddrPort, dst netip.AddrPort) func(header.IPv4) bool {
	return func(ip header.IPv4) bool {
		if !isTCP(ip) || srcOf(ip) != src.Addr() || dstOf(ip) != dst.Addr() {
			return false
		}
		tcp := header.TCP(ip.Payload())
		return tcp.SourcePort() == src.Port() && tcp.DestinationPort() == dst.Port()
	}
}

func TestNewValidates(t *testing.T) {
	if _, err := New(nil, Handlers{}, Options{TunAddr: tunAddr}); err == nil {
		t.Error("New(nil device): want error")
	}
	if _, err := New(newMemDevice(), Handlers{}, Options{}); err == nil {
		t.Error("New without TunAddr: want error")
	}
	if _, err := New(newMemDevice(), Handlers{}, Options{TunAddr: netip.MustParseAddr("fd00::1")}); err == nil {
		t.Error("New with IPv6 TunAddr: want error")
	}
	s, err := New(newMemDevice(), Handlers{}, Options{TunAddr: tunAddr})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.maxInFlight != 1024 {
		t.Errorf("default MaxInFlight = %d, want 1024", s.maxInFlight)
	}
}

func TestTCPRequestAddressesAndReject(t *testing.T) {
	reqs := make(chan *TCPRequest, 1)
	_, dev := startStack(t, Handlers{TCP: func(r *TCPRequest) { reqs <- r }}, Options{})

	dev.send(tcpPacket(appTCP, remoteTCP, 1000, 0, header.TCPFlagSyn, nil))
	r := waitFor(t, reqs)
	if r.Src != appTCP || r.Dst != remoteTCP {
		t.Fatalf("request %v -> %v, want %v -> %v", r.Src, r.Dst, appTCP, remoteTCP)
	}
	r.Reject()
	r.Reject() // a second call is harmless

	ip := dev.next(t, tcpFrom(remoteTCP, appTCP))
	tcp := header.TCP(ip.Payload())
	if !tcp.Flags().Contains(header.TCPFlagRst) {
		t.Fatalf("flags = %v, want RST", tcp.Flags())
	}
	if tcp.AckNumber() != 1001 {
		t.Fatalf("RST ack = %d, want 1001", tcp.AckNumber())
	}
	if _, err := r.Accept(); err == nil {
		t.Fatal("Accept after Reject: want error")
	}
}

func TestTCPWithoutHandlerIsReset(t *testing.T) {
	_, dev := startStack(t, Handlers{}, Options{})
	dev.send(tcpPacket(appTCP, remoteTCP, 1000, 0, header.TCPFlagSyn, nil))
	ip := dev.next(t, tcpFrom(remoteTCP, appTCP))
	if !header.TCP(ip.Payload()).Flags().Contains(header.TCPFlagRst) {
		t.Fatal("want RST without a TCP handler")
	}
}

func TestTCPAcceptHandshakeAndData(t *testing.T) {
	type result struct {
		c   *TCPConn
		err error
	}
	accepted := make(chan result, 1)
	_, dev := startStack(t, Handlers{TCP: func(r *TCPRequest) {
		c, err := r.Accept()
		accepted <- result{c, err}
	}}, Options{})

	dev.send(tcpPacket(appTCP, remoteTCP, 1000, 0, header.TCPFlagSyn, nil))
	ip := dev.next(t, tcpFrom(remoteTCP, appTCP))
	synack := header.TCP(ip.Payload())
	if !synack.Flags().Contains(header.TCPFlagSyn|header.TCPFlagAck) || synack.AckNumber() != 1001 {
		t.Fatalf("got flags %v ack %d, want SYN-ACK ack 1001", synack.Flags(), synack.AckNumber())
	}
	serverISN := synack.SequenceNumber()
	dev.send(tcpPacket(appTCP, remoteTCP, 1001, serverISN+1, header.TCPFlagAck, nil))

	res := waitFor(t, accepted)
	if res.err != nil {
		t.Fatalf("Accept: %v", res.err)
	}
	c := res.c
	defer c.Close()
	if c.Src() != appTCP || c.Dst() != remoteTCP {
		t.Fatalf("conn %v -> %v", c.Src(), c.Dst())
	}

	// Keepalive: idle 60 s, interval 30 s, 9 probes.
	if !c.ep.SocketOptions().GetKeepAlive() {
		t.Error("keepalive is off")
	}
	var idle tcpip.KeepaliveIdleOption
	var intvl tcpip.KeepaliveIntervalOption
	if err := c.ep.GetSockOpt(&idle); err != nil || time.Duration(idle) != 60*time.Second {
		t.Errorf("keepalive idle = %v (%v)", time.Duration(idle), err)
	}
	if err := c.ep.GetSockOpt(&intvl); err != nil || time.Duration(intvl) != 30*time.Second {
		t.Errorf("keepalive interval = %v (%v)", time.Duration(intvl), err)
	}
	if n, err := c.ep.GetSockOptInt(tcpip.KeepaliveCountOption); err != nil || n != 9 {
		t.Errorf("keepalive count = %d (%v)", n, err)
	}

	// App -> stack data.
	dev.send(tcpPacket(appTCP, remoteTCP, 1001, serverISN+1, header.TCPFlagAck|header.TCPFlagPsh, []byte("ping")))
	buf := make([]byte, 16)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("Read = %q, %v", buf[:n], err)
	}

	// Stack -> app data.
	if _, err := c.Write([]byte("pong")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	match := tcpFrom(remoteTCP, appTCP)
	ip = dev.next(t, func(ip header.IPv4) bool { return match(ip) && len(header.TCP(ip.Payload()).Payload()) > 0 })
	if got := header.TCP(ip.Payload()).Payload(); !bytes.Equal(got, []byte("pong")) {
		t.Fatalf("payload = %q", got)
	}

	// Abort sends RST to the app.
	c.Abort()
	ip = dev.next(t, func(ip header.IPv4) bool {
		return match(ip) && header.TCP(ip.Payload()).Flags().Contains(header.TCPFlagRst)
	})
	if _, err := c.Read(buf); err == nil {
		t.Fatal("Read after Abort: want error")
	}
}

// handshake completes the app side of a TCP handshake from app to remoteTCP
// whose SYN the handler accepts.
func handshake(t *testing.T, dev *memDevice, app netip.AddrPort) {
	t.Helper()
	dev.send(tcpPacket(app, remoteTCP, 1000, 0, header.TCPFlagSyn, nil))
	synack := header.TCP(dev.next(t, tcpFrom(remoteTCP, app)).Payload())
	if !synack.Flags().Contains(header.TCPFlagSyn | header.TCPFlagAck) {
		t.Fatalf("got flags %v, want SYN-ACK", synack.Flags())
	}
	dev.send(tcpPacket(app, remoteTCP, 1001, synack.SequenceNumber()+1, header.TCPFlagAck, nil))
}

func TestCloseResetsOpenConnections(t *testing.T) {
	// The engine stops the stack before the device: Close must get the RST
	// of every open connection onto the device even while the TUN keeps
	// delivering packets.
	const conns = 64
	for _, busy := range []bool{false, true} {
		name := "idle device"
		if busy {
			name = "busy device"
		}
		t.Run(name, func(t *testing.T) {
			accepted := make(chan *TCPConn, conns)
			s, dev := startStack(t, Handlers{TCP: func(r *TCPRequest) {
				if c, err := r.Accept(); err == nil {
					accepted <- c
				}
			}}, Options{})
			open := map[uint16]bool{}
			for i := range conns {
				app := netip.AddrPortFrom(tunAddr, uint16(41000+i))
				handshake(t, dev, app)
				c := waitFor(t, accepted)
				defer c.Close()
				open[app.Port()] = true
			}

			if busy {
				dev.flood.Store(true)
				dev.send(ipv6Packet()) // wake the blocked read into flood mode
				for s.Counters().IPv6 < 100 {
					time.Sleep(time.Millisecond)
				}
			}
			s.Close()
			deadline := time.After(3 * time.Second)
			for len(open) > 0 {
				select {
				case p := <-dev.out:
					ip := header.IPv4(p)
					if !isTCP(ip) || srcOf(ip) != remoteTCP.Addr() {
						continue
					}
					if tcp := header.TCP(ip.Payload()); tcp.Flags().Contains(header.TCPFlagRst) {
						delete(open, tcp.DestinationPort())
					}
				case <-deadline:
					t.Fatalf("no RST for %d of %d connections", len(open), conns)
				}
			}
		})
	}
}

func TestAcceptAfterCloseFails(t *testing.T) {
	reqs := make(chan *TCPRequest, 1)
	s, dev := startStack(t, Handlers{TCP: func(r *TCPRequest) { reqs <- r }}, Options{})
	dev.send(tcpPacket(appTCP, remoteTCP, 1000, 0, header.TCPFlagSyn, nil))
	r := waitFor(t, reqs)
	s.Close()

	done := make(chan error, 1)
	go func() {
		c, err := r.Accept()
		if c != nil {
			c.Close()
		}
		done <- err
	}()
	if err := waitFor(t, done); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept after Close = %v, want net.ErrClosed", err)
	}
	r.Reject() // harmless after the failed Accept
}

func TestMaxInFlightLimitsPendingSYNs(t *testing.T) {
	reqs := make(chan *TCPRequest, 4)
	_, dev := startStack(t, Handlers{TCP: func(r *TCPRequest) { reqs <- r }}, Options{MaxInFlight: 1})
	first := ap("172.19.0.1:40001")
	second := ap("172.19.0.1:40002")

	dev.send(tcpPacket(first, remoteTCP, 1000, 0, header.TCPFlagSyn, nil))
	r := waitFor(t, reqs)
	if r.Src != first {
		t.Fatalf("first request from %v, want %v", r.Src, first)
	}
	// The forwarder is full: the second SYN is dropped, not queued.
	dev.send(tcpPacket(second, remoteTCP, 2000, 0, header.TCPFlagSyn, nil))
	select {
	case extra := <-reqs:
		t.Fatalf("request from %v beyond MaxInFlight 1", extra.Src)
	case <-time.After(200 * time.Millisecond):
	}
	// Answering the first frees the slot; the app's SYN retransmit gets in.
	r.Reject()
	dev.send(tcpPacket(second, remoteTCP, 2000, 0, header.TCPFlagSyn, nil))
	if r2 := waitFor(t, reqs); r2.Src != second {
		t.Fatalf("second request from %v, want %v", r2.Src, second)
	}
}

func TestTCPCloseWriteSendsFIN(t *testing.T) {
	accepted := make(chan *TCPConn, 1)
	_, dev := startStack(t, Handlers{TCP: func(r *TCPRequest) {
		c, err := r.Accept()
		if err == nil {
			accepted <- c
		}
	}}, Options{})
	handshake(t, dev, appTCP)
	c := waitFor(t, accepted)
	defer c.Close()
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	match := tcpFrom(remoteTCP, appTCP)
	dev.next(t, func(ip header.IPv4) bool {
		return match(ip) && header.TCP(ip.Payload()).Flags().Contains(header.TCPFlagFin)
	})
}

func TestUDPRoundTrip(t *testing.T) {
	conns := make(chan *UDPConn, 2)
	_, dev := startStack(t, Handlers{UDP: func(c *UDPConn) { conns <- c }}, Options{})

	dev.send(udpPacket(appUDP, remoteUDP, []byte("hello")))
	c := waitFor(t, conns)
	defer c.Close()
	if c.Src() != appUDP || c.Dst() != remoteUDP {
		t.Fatalf("conn %v -> %v", c.Src(), c.Dst())
	}
	buf := make([]byte, 64)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := c.Read(buf)
	if err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("Read = %q, %v", buf[:n], err)
	}

	// A second datagram of the same 4-tuple reaches the same conn.
	dev.send(udpPacket(appUDP, remoteUDP, []byte("again")))
	n, err = c.Read(buf)
	if err != nil || string(buf[:n]) != "again" {
		t.Fatalf("second Read = %q, %v", buf[:n], err)
	}
	select {
	case <-conns:
		t.Fatal("handler called twice for one 4-tuple")
	default:
	}

	if _, err := c.Write([]byte("world")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	ip := dev.next(t, isUDP)
	if srcOf(ip) != remoteUDP.Addr() || dstOf(ip) != appUDP.Addr() {
		t.Fatalf("reply %v -> %v", srcOf(ip), dstOf(ip))
	}
	udp := header.UDP(ip.Payload())
	if udp.SourcePort() != remoteUDP.Port() || udp.DestinationPort() != appUDP.Port() {
		t.Fatalf("reply ports %d -> %d", udp.SourcePort(), udp.DestinationPort())
	}
	if !bytes.Equal(udp.Payload(), []byte("world")) {
		t.Fatalf("reply payload %q", udp.Payload())
	}
	if !udp.IsChecksumValid(ip.SourceAddress(), ip.DestinationAddress(), checksumOf(udp.Payload())) {
		t.Fatal("reply checksum invalid")
	}
}

func TestFilterCountersAndCallbacks(t *testing.T) {
	var mu sync.Mutex
	var loops []netip.Addr
	echoes := make(chan []byte, 4)
	udpConns := make(chan *UDPConn, 8)
	s, dev := startStack(t, Handlers{
		UDP:      func(c *UDPConn) { udpConns <- c },
		ICMPEcho: func(pkt []byte) { echoes <- pkt },
		Loop: func(src netip.Addr) {
			mu.Lock()
			loops = append(loops, src)
			mu.Unlock()
		},
	}, Options{LinkAddrs: func() []netip.Addr { return []netip.Addr{linkAddr} }})

	echo := icmpPacket(tunAddr, netip.MustParseAddr("8.8.8.8"), header.ICMPv4Echo, []byte("abcdefgh"))
	wantEcho := append([]byte(nil), echo...)
	dev.send(echo)
	dev.send(ipv6Packet())
	dev.send(udpPacket(ap("10.0.0.5:5000"), remoteUDP, []byte("x")))
	dev.send(udpPacket(netip.AddrPortFrom(linkAddr, 5000), remoteUDP, []byte("x")))
	dev.send(udpPacket(appUDP, ap("224.0.0.251:5353"), []byte("x")))
	dev.send(udpPacket(appUDP, ap("255.255.255.255:67"), []byte("x")))
	dev.send(udpPacket(appUDP, ap("172.19.0.3:137"), []byte("x")))
	dev.send(icmpPacket(tunAddr, netip.MustParseAddr("8.8.8.8"), header.ICMPv4DstUnreachable, make([]byte, 28)))
	dev.send([]byte{0x45, 0, 0})
	// A bigger packet that reuses the read buffer after the echo request.
	dev.send(udpPacket(appUDP, remoteUDP, bytes.Repeat([]byte{0xee}, 200)))

	got := waitFor(t, echoes)
	c := waitFor(t, udpConns)
	defer c.Close()
	if !bytes.Equal(got, wantEcho) {
		t.Fatalf("ICMPEcho got %x, want %x (not a private copy?)", got, wantEcho)
	}

	want := Counters{IPv6: 1, NotFromTun: 1, Loop: 1, Multicast: 3, ICMPOther: 1, Malformed: 1, Injected: 1}
	deadline := time.Now().Add(3 * time.Second)
	for s.Counters() != want {
		if time.Now().After(deadline) {
			t.Fatalf("Counters = %+v, want %+v", s.Counters(), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(loops) != 1 || loops[0] != linkAddr {
		t.Fatalf("Loop callbacks = %v", loops)
	}
	select {
	case extra := <-udpConns:
		t.Fatalf("filtered packet reached the UDP handler: %v -> %v", extra.Src(), extra.Dst())
	default:
	}
}

func TestICMPEchoWithoutHandlerIsDropped(t *testing.T) {
	s, dev := startStack(t, Handlers{}, Options{})
	dev.send(icmpPacket(tunAddr, netip.MustParseAddr("8.8.8.8"), header.ICMPv4Echo, []byte("abc")))
	dev.send(udpPacket(appUDP, remoteUDP, []byte("x"))) // marker: processed after the echo
	deadline := time.Now().Add(3 * time.Second)
	for s.Counters().Injected != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("Counters = %+v", s.Counters())
		}
		time.Sleep(10 * time.Millisecond)
	}
	// No echo reply from the stack itself (spec 6.11: never answer a ping falsely).
	select {
	case p := <-dev.out:
		ip := header.IPv4(p)
		if ip.Protocol() == uint8(header.ICMPv4ProtocolNumber) && header.ICMPv4(ip.Payload()).Type() == header.ICMPv4EchoReply {
			t.Fatal("stack answered the ping itself")
		}
	case <-time.After(100 * time.Millisecond):
	}
}

func TestWriteRaw(t *testing.T) {
	s, dev := startStack(t, Handlers{}, Options{})
	pkt := udpPacket(remoteUDP, appUDP, []byte("raw"))
	if err := s.WriteRaw(pkt); err != nil {
		t.Fatalf("WriteRaw: %v", err)
	}
	got := dev.next(t, nil)
	if !bytes.Equal(got, pkt) {
		t.Fatalf("device got %x, want %x", []byte(got), pkt)
	}
	s.Close()
	if err := s.WriteRaw(pkt); err == nil {
		t.Fatal("WriteRaw after Close: want error")
	}
}

func TestRunStopsOnClose(t *testing.T) {
	dev := newMemDevice()
	s, err := New(dev, Handlers{}, Options{TunAddr: tunAddr})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Run(context.Background()) }()
	time.Sleep(20 * time.Millisecond)
	s.Close()
	s.Close() // idempotent
	if err := waitFor(t, done); err != nil {
		t.Fatalf("Run after Close = %v, want nil", err)
	}
	dev.Close()
}

func TestRunStopsOnContext(t *testing.T) {
	dev := newMemDevice()
	defer dev.Close()
	s, err := New(dev, Handlers{}, Options{TunAddr: tunAddr})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	cancel()
	if err := waitFor(t, done); err != nil {
		t.Fatalf("Run after cancel = %v, want nil", err)
	}
	if err := s.Run(context.Background()); err == nil {
		t.Fatal("second Run: want error")
	}
}

func TestRunReportsDeviceError(t *testing.T) {
	dev := newMemDevice()
	s, err := New(dev, Handlers{}, Options{TunAddr: tunAddr})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	done := make(chan error, 1)
	go func() { done <- s.Run(context.Background()) }()
	dev.Close()
	if err := waitFor(t, done); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("Run = %v, want os.ErrClosed", err)
	}
}

func TestTCPConnIsNetConn(t *testing.T) {
	// Compile-time shape checks for the relay.
	var _ interface {
		net.Conn
		CloseWrite() error
		Abort()
		Src() netip.AddrPort
		Dst() netip.AddrPort
	} = (*TCPConn)(nil)
	var _ interface {
		net.Conn
		Src() netip.AddrPort
		Dst() netip.AddrPort
	} = (*UDPConn)(nil)
}
