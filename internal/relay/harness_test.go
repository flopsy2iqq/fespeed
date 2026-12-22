package relay

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/netstack"
)

var tunIP = netip.MustParseAddr("172.19.0.1")

// pipeDevice is the TUN of the relay's netstack, wired to an app-side gVisor
// stack: the app stack's packets are read from in, the relay stack's packets
// are injected into the app stack.
type pipeDevice struct {
	in     chan []byte
	appEP  *channel.Endpoint
	closed chan struct{}
	once   sync.Once
}

func (d *pipeDevice) ReadPacket(buf []byte) (int, error) {
	select {
	case p := <-d.in:
		return copy(buf, p), nil
	case <-d.closed:
		return 0, os.ErrClosed
	}
}

func (d *pipeDevice) WritePacket(p []byte) error {
	select {
	case <-d.closed:
		return os.ErrClosed
	default:
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(p))})
	d.appEP.InjectInbound(ipv4.ProtocolNumber, pkb)
	pkb.DecRef()
	return nil
}

func (d *pipeDevice) MTU() int { return 1500 }

func (d *pipeDevice) Close() { d.once.Do(func() { close(d.closed) }) }

// harness runs a relay behind a real netstack. The apps live in a second
// gVisor stack (address 172.19.0.1) whose traffic goes through the TUN pipe.
// The relay dials with a fake hedged dialer that sends each link to its own
// loopback server.
type harness struct {
	t   *testing.T
	clk *clock
	d   Deps
	r   *Relay
	ns  *netstack.Stack
	app *stack.Stack

	mu      sync.Mutex
	targets map[model.LinkID]string
	dials   []model.LinkID
}

func newHarness(t *testing.T, tune func(*tuning), ids ...model.LinkID) *harness {
	t.Helper()
	clk := newClock()
	h := &harness{t: t, clk: clk, d: testDeps(clk, ids...), targets: make(map[model.LinkID]string)}
	tn := defaultTuning()
	if tune != nil {
		tune(&tn)
	}

	appEP := channel.New(1024, 1500, "")
	app := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	if err := app.CreateNIC(1, appEP); err != nil {
		t.Fatalf("app NIC: %s", err)
	}
	if err := app.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4(tunIP.As4()), PrefixLen: 30},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("app address: %s", err)
	}
	app.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	h.app = app

	dev := &pipeDevice{in: make(chan []byte, 1024), appEP: appEP, closed: make(chan struct{})}
	var relayRef *Relay
	ns, err := netstack.New(dev, netstack.Handlers{
		TCP: func(r *netstack.TCPRequest) { relayRef.HandleTCP(r) },
		UDP: func(c *netstack.UDPConn) { relayRef.HandleUDP(c) },
	}, netstack.Options{TunAddr: tunIP})
	if err != nil {
		t.Fatalf("netstack: %v", err)
	}
	h.ns = ns
	h.d.WriteRaw = ns.WriteRaw
	h.r = newRelay(h.d, tn)
	h.r.dial = h.dial
	relayRef = h.r

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		ns.Run(ctx)
	}()
	go func() {
		for {
			pkt := appEP.ReadContext(ctx)
			if pkt == nil {
				return
			}
			var b []byte
			for _, s := range pkt.AsSlices() {
				b = append(b, s...)
			}
			pkt.DecRef()
			select {
			case dev.in <- b:
			case <-dev.closed:
				return
			}
		}
	}()
	t.Cleanup(func() {
		h.r.Close()
		ns.Close()
		cancel()
		dev.Close()
		<-runDone
		appEP.Close()
		app.Close()
		app.Wait()
	})
	return h
}

// target sends the dials of link to addr.
func (h *harness) target(link model.LinkID, addr string) {
	h.mu.Lock()
	h.targets[link] = addr
	h.mu.Unlock()
}

func (h *harness) dialed() []model.LinkID {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.dials)
}

// dial is a sequential stand-in for dialer.DialHedged: it tries the
// attempts in order and stops at a refusal.
func (h *harness) dial(ctx context.Context, dst netip.AddrPort, attempts []dialer.Attempt, budget time.Duration) (dialer.Result, error) {
	var res dialer.Result
	var last dialer.LinkError
	for _, a := range attempts {
		h.mu.Lock()
		h.dials = append(h.dials, a.Link.ID)
		addr := h.targets[a.Link.ID]
		h.mu.Unlock()
		var nd net.Dialer
		c, err := nd.DialContext(ctx, "tcp4", addr)
		if err == nil {
			res.Conn, res.Link, res.ConnectRTT = c.(*net.TCPConn), a.Link.ID, time.Millisecond
			return res, nil
		}
		last = dialer.LinkError{Link: a.Link.ID, Fail: dialer.Classify(err), Err: err}
		res.Errors = append(res.Errors, last)
		if last.Fail == dialer.FailRefused {
			break
		}
	}
	if len(res.Errors) == 0 {
		return res, errors.New("fake dial: no attempts")
	}
	return res, fmt.Errorf("fake dial %v: %w", dst, last)
}

// holdDial lets the relay's dials through h.dial but holds the n-th one
// (counting from 1) until release is closed; held is closed when it waits.
// Call it before the first app connection.
func (h *harness) holdDial(n int32) (held <-chan struct{}, release chan<- struct{}) {
	heldc, releasec := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	h.r.dial = func(ctx context.Context, dst netip.AddrPort, attempts []dialer.Attempt, budget time.Duration) (dialer.Result, error) {
		if calls.Add(1) == n {
			close(heldc)
			select {
			case <-releasec:
			case <-ctx.Done():
				return dialer.Result{}, ctx.Err()
			}
		}
		return h.dial(ctx, dst, attempts, budget)
	}
	return heldc, releasec
}

// dialApp connects from the app stack to dst.
func (h *harness) dialApp(dst string) (*gonet.TCPConn, error) {
	ap := netip.MustParseAddrPort(dst)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return gonet.DialContextTCP(ctx, h.app, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ap.Addr().As4()), Port: ap.Port()}, ipv4.ProtocolNumber)
}

func (h *harness) mustDialApp(dst string) *gonet.TCPConn {
	h.t.Helper()
	c, err := h.dialApp(dst)
	if err != nil {
		h.t.Fatalf("app dial %s: %v", dst, err)
	}
	h.t.Cleanup(func() { c.Close() })
	return c
}

// udpApp opens a connected UDP socket in the app stack.
func (h *harness) udpApp(dst string) *gonet.UDPConn {
	h.t.Helper()
	ap := netip.MustParseAddrPort(dst)
	c, err := gonet.DialUDP(h.app, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(ap.Addr().As4()), Port: ap.Port()}, ipv4.ProtocolNumber)
	if err != nil {
		h.t.Fatalf("app udp %s: %v", dst, err)
	}
	h.t.Cleanup(func() { c.Close() })
	return c
}

// startServer runs a loopback TCP server whose connections fn handles.
func startServer(t *testing.T, fn func(c *net.TCPConn)) string {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.AcceptTCP()
			if err != nil {
				return
			}
			go fn(c)
		}
	}()
	return ln.Addr().String()
}

// closedPort returns a loopback address nobody listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// echo copies until the client's FIN, then sends its own.
func echo(c *net.TCPConn) {
	defer c.Close()
	io.Copy(c, c)
	c.CloseWrite()
}

// readRecord reads one TLS record (a ClientHello) from c.
func readRecord(c net.Conn) ([]byte, error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, err
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, err
	}
	return append(hdr, body...), nil
}

// helloServer reads a ClientHello, reports it on got and then runs then.
func helloServer(t *testing.T, got chan<- []byte, then func(c *net.TCPConn)) string {
	return startServer(t, func(c *net.TCPConn) {
		defer c.Close()
		hello, err := readRecord(c)
		if err != nil {
			return
		}
		got <- hello
		then(c)
	})
}

// silent keeps the connection open without answering.
func silent(c *net.TCPConn) { io.Copy(io.Discard, c) }

// answer sends name, then echoes.
func answer(name string) func(c *net.TCPConn) {
	return func(c *net.TCPConn) {
		c.Write([]byte(name))
		io.Copy(c, c)
	}
}

func readN(t *testing.T, c net.Conn, n int) string {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	buf := make([]byte, n)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatalf("read %d bytes: %v (got %q)", n, err, buf)
	}
	return string(buf)
}

// expectReset waits for the connection to fail with something other than EOF.
func expectReset(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1024)
	for {
		_, err := c.Read(buf)
		if err == nil {
			continue
		}
		var ne net.Error
		if errors.Is(err, io.EOF) || errors.As(err, &ne) && ne.Timeout() {
			t.Fatalf("read ended with %v, want a reset", err)
		}
		return
	}
}

// expectOpen checks that nothing arrives and the connection stays up.
func expectOpen(t *testing.T, c net.Conn, d time.Duration) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(d))
	defer c.SetReadDeadline(time.Time{})
	buf := make([]byte, 1)
	n, err := c.Read(buf)
	var ne net.Error
	if n != 0 || err == nil || !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("read = %d, %v; want a timeout on an open connection", n, err)
	}
}
