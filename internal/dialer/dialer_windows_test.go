//go:build windows

package dialer

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

var loopbackIP = netip.MustParseAddr("127.0.0.1")

// loopbackLink returns a Link bound to the loopback interface.
func loopbackLink(t *testing.T) Link {
	t.Helper()
	idx := uint32(1)
	ifs, err := net.Interfaces()
	if err == nil {
		for _, ifc := range ifs {
			if ifc.Flags&net.FlagLoopback != 0 {
				idx = uint32(ifc.Index)
				break
			}
		}
	}
	return Link{ID: "{00000000-0000-0000-0000-00000000000A}", IPv4: loopbackIP, IfIndex: idx}
}

// unicastIF reads IP_UNICAST_IF back from a socket. Windows takes the index
// in network byte order on set but returns it in host byte order on get
// (verified on Windows 10 19045: setting host-order 1 fails with
// WSAEADDRNOTAVAIL, setting network-order 1 reads back as host-order 1).
func unicastIF(t *testing.T, rc syscall.RawConn) uint32 {
	t.Helper()
	var buf [4]byte
	var gerr error
	if err := rc.Control(func(fd uintptr) {
		n := int32(len(buf))
		gerr = windows.Getsockopt(windows.Handle(fd), windows.IPPROTO_IP, IPUnicastIF, &buf[0], &n)
	}); err != nil {
		t.Fatalf("rawconn control: %v", err)
	}
	if gerr != nil {
		t.Fatalf("getsockopt IP_UNICAST_IF: %v", gerr)
	}
	return binary.NativeEndian.Uint32(buf[:])
}

// rcvBuf reads SO_RCVBUF back from a socket.
func rcvBuf(t *testing.T, rc syscall.RawConn) int {
	t.Helper()
	var v int
	var gerr error
	if err := rc.Control(func(fd uintptr) {
		v, gerr = windows.GetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_RCVBUF)
	}); err != nil {
		t.Fatalf("rawconn control: %v", err)
	}
	if gerr != nil {
		t.Fatalf("getsockopt SO_RCVBUF: %v", gerr)
	}
	return v
}

func listenTCP(t *testing.T) *net.TCPListener {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// closedPort returns a loopback port with no listener.
func closedPort(t *testing.T) netip.AddrPort {
	t.Helper()
	ln := listenTCP(t)
	ap := ln.Addr().(*net.TCPAddr).AddrPort()
	ln.Close()
	return netip.AddrPortFrom(loopbackIP, ap.Port())
}

func TestDialTCPLoopback(t *testing.T) {
	l := loopbackLink(t)
	ln := listenTCP(t)
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b, _ := io.ReadAll(c)
		got <- string(b)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := DialTCP(ctx, l, ln.Addr().(*net.TCPAddr).AddrPort())
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	if la := c.LocalAddr().(*net.TCPAddr).AddrPort().Addr(); la != loopbackIP {
		t.Errorf("local addr = %v, want %v", la, loopbackIP)
	}
	rc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if idx := unicastIF(t, rc); idx != l.IfIndex {
		t.Errorf("IP_UNICAST_IF = %d, want %d", idx, l.IfIndex)
	}
	c.Write([]byte("hello"))
	c.Close()
	select {
	case s := <-got:
		if s != "hello" {
			t.Errorf("server got %q", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server got nothing")
	}
}

func TestDialTCPRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := DialTCP(ctx, loopbackLink(t), closedPort(t))
	if err == nil {
		t.Fatal("DialTCP to a closed port succeeded")
	}
	if f := Classify(err); f != FailRefused {
		t.Errorf("Classify(%v) = %v, want refused", err, f)
	}
}

func TestDialTCPBindFailure(t *testing.T) {
	l := loopbackLink(t)
	l.IPv4 = netip.MustParseAddr("192.0.2.123") // TEST-NET-1, never assigned locally
	ln := listenTCP(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := DialTCP(ctx, l, ln.Addr().(*net.TCPAddr).AddrPort())
	if err == nil {
		t.Fatal("DialTCP from an unassigned address succeeded")
	}
	if f := Classify(err); f != FailBind {
		t.Errorf("Classify(%v) = %v, want bind", err, f)
	}
}

func TestDialRequiresBinding(t *testing.T) {
	ln := listenTCP(t)
	dst := ln.Addr().(*net.TCPAddr).AddrPort()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for name, l := range map[string]Link{
		"no ifindex": {IPv4: loopbackIP},
		"no address": {IfIndex: loopbackLink(t).IfIndex},
		"ipv6":       {IPv4: netip.IPv6Loopback(), IfIndex: loopbackLink(t).IfIndex},
	} {
		if c, err := DialTCP(ctx, l, dst); err == nil {
			c.Close()
			t.Errorf("%s: DialTCP succeeded without a binding", name)
		} else if f := Classify(err); f != FailBind {
			t.Errorf("%s: Classify(%v) = %v, want bind", name, err, f)
		}
		if c, err := DialUDP(ctx, l, dst); err == nil {
			c.Close()
			t.Errorf("%s: DialUDP succeeded without a binding", name)
		}
		if c, err := ListenUDP(l); err == nil {
			c.Close()
			t.Errorf("%s: ListenUDP succeeded without a binding", name)
		}
	}
}

func TestDialTCPCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := DialTCP(ctx, loopbackLink(t), closedPort(t))
	if f := Classify(err); f != FailCanceled {
		t.Errorf("Classify(%v) = %v, want canceled", err, f)
	}
}

func TestUDPLoopback(t *testing.T) {
	l := loopbackLink(t)
	srv, err := ListenUDP(l)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer srv.Close()
	srvAddr := srv.LocalAddr().(*net.UDPAddr).AddrPort()
	if srvAddr.Addr() != loopbackIP || srvAddr.Port() == 0 {
		t.Fatalf("ListenUDP bound to %v", srvAddr)
	}
	rc, err := srv.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if idx := unicastIF(t, rc); idx != l.IfIndex {
		t.Errorf("ListenUDP IP_UNICAST_IF = %d, want %d", idx, l.IfIndex)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := DialUDP(ctx, l, srvAddr)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer c.Close()
	if ra := c.RemoteAddr(); ra == nil {
		t.Fatal("DialUDP returned an unconnected socket")
	}
	crc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if idx := unicastIF(t, crc); idx != l.IfIndex {
		t.Errorf("DialUDP IP_UNICAST_IF = %d, want %d", idx, l.IfIndex)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 16)
	srv.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, from, err := srv.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "ping" || from.Addr() != loopbackIP {
		t.Fatalf("got %q from %v", buf[:n], from)
	}
	if _, err := srv.WriteToUDPAddrPort([]byte("pong"), from); err != nil {
		t.Fatalf("reply: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err = c.Read(buf)
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("client read %q, %v", buf[:n], err)
	}
}

// TestUDPReceiveBuffer checks that relay UDP sockets get a receive buffer at
// least as large as the one Chrome gives its own QUIC sockets (1 MiB): the
// Windows default of 64 KiB holds about 2 ms of a 250 Mbit/s QUIC download,
// so any reader pause drops whole bursts.
func TestUDPReceiveBuffer(t *testing.T) {
	const minBuf = 1 << 20
	l := loopbackLink(t)
	srv, err := ListenUDP(l)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	defer srv.Close()
	rc, err := srv.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if n := rcvBuf(t, rc); n < minBuf {
		t.Errorf("ListenUDP SO_RCVBUF = %d, want >= %d", n, minBuf)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := DialUDP(ctx, l, srv.LocalAddr().(*net.UDPAddr).AddrPort())
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer c.Close()
	crc, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if n := rcvBuf(t, crc); n < minBuf {
		t.Errorf("DialUDP SO_RCVBUF = %d, want >= %d", n, minBuf)
	}
}

// TestDialHedgedRefusedLoopback dials a real closed port: the refusal is final
// and no second attempt is made.
func TestDialHedgedRefusedLoopback(t *testing.T) {
	var calls atomic.Int32
	old := dialAttempt
	dialAttempt = func(ctx context.Context, l Link, dst netip.AddrPort) (*net.TCPConn, error) {
		calls.Add(1)
		return DialTCP(ctx, l, dst)
	}
	t.Cleanup(func() { dialAttempt = old })

	a := loopbackLink(t)
	b := a
	b.ID = model.LinkID("{00000000-0000-0000-0000-00000000000B}")
	res, err := DialHedged(context.Background(), closedPort(t),
		[]Attempt{{Link: a}, {Link: b, After: 50 * time.Millisecond}}, 10*time.Second)
	if Classify(err) != FailRefused {
		t.Fatalf("err = %v, want refused", err)
	}
	if len(res.Errors) != 1 || res.Errors[0].Fail != FailRefused {
		t.Errorf("Errors = %+v", res.Errors)
	}
	time.Sleep(150 * time.Millisecond)
	if n := calls.Load(); n != 1 {
		t.Errorf("dials = %d, want 1", n)
	}
}

func TestDialHedgedLoopbackSuccess(t *testing.T) {
	ln := listenTCP(t)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			io.Copy(io.Discard, c)
		}
	}()
	res, err := DialHedged(context.Background(), ln.Addr().(*net.TCPAddr).AddrPort(),
		[]Attempt{{Link: loopbackLink(t)}}, 10*time.Second)
	if err != nil {
		t.Fatalf("DialHedged: %v", err)
	}
	defer res.Conn.Close()
	// The Windows monotonic clock ticks coarsely, so a loopback connect may
	// measure 0.
	if res.ConnectRTT < 0 || res.ConnectRTT > 5*time.Second {
		t.Errorf("ConnectRTT = %v", res.ConnectRTT)
	}
}

func TestControlRejectsZeroIndex(t *testing.T) {
	lc := net.ListenConfig{Control: Control(Link{IPv4: loopbackIP})}
	c, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err == nil {
		c.Close()
		t.Fatal("Control accepted a zero interface index")
	}
	if Classify(err) != FailBind {
		t.Errorf("Classify(%v) = %v, want bind", err, Classify(err))
	}
}
