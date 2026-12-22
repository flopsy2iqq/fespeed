package relay

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"

	"github.com/flopsy2iqq/fespeed/internal/balancer"
	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

type dgram struct {
	addr netip.AddrPort
	data []byte
}

// fakeSock is an outgoing UDP socket: tests push what remotes send into in
// and read what the relay sent from out.
type fakeSock struct {
	link   model.LinkID
	in     chan dgram
	out    chan dgram
	closed chan struct{}
	once   sync.Once
}

func (s *fakeSock) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	select {
	case d := <-s.in:
		return copy(b, d.data), d.addr, nil
	case <-s.closed:
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

func (s *fakeSock) WriteToUDPAddrPort(b []byte, a netip.AddrPort) (int, error) {
	select {
	case <-s.closed:
		return 0, net.ErrClosed
	default:
	}
	s.out <- dgram{a, bytes.Clone(b)}
	return len(b), nil
}

func (s *fakeSock) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func (s *fakeSock) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

// fakeUDPApp is the stack side of one app 4-tuple: tests push the app's
// datagrams into in and read what the relay delivered from out.
type fakeUDPApp struct {
	src, dst netip.AddrPort
	in       chan []byte
	out      chan []byte
	closed   chan struct{}
	once     sync.Once
}

func newFakeUDPApp(src, dst string) *fakeUDPApp {
	return &fakeUDPApp{
		src:    netip.MustParseAddrPort(src),
		dst:    netip.MustParseAddrPort(dst),
		in:     make(chan []byte, 64),
		out:    make(chan []byte, 64),
		closed: make(chan struct{}),
	}
}

func (a *fakeUDPApp) Read(b []byte) (int, error) {
	select {
	case d := <-a.in:
		return copy(b, d), nil
	case <-a.closed:
		return 0, io.EOF
	}
}

func (a *fakeUDPApp) Write(b []byte) (int, error) {
	select {
	case <-a.closed:
		return 0, net.ErrClosed
	default:
	}
	a.out <- bytes.Clone(b)
	return len(b), nil
}

func (a *fakeUDPApp) Close() error {
	a.once.Do(func() { close(a.closed) })
	return nil
}

func (a *fakeUDPApp) isClosed() bool {
	select {
	case <-a.closed:
		return true
	default:
		return false
	}
}

func (a *fakeUDPApp) LocalAddr() net.Addr              { return net.UDPAddrFromAddrPort(a.dst) }
func (a *fakeUDPApp) RemoteAddr() net.Addr             { return net.UDPAddrFromAddrPort(a.src) }
func (a *fakeUDPApp) SetDeadline(time.Time) error      { return nil }
func (a *fakeUDPApp) SetReadDeadline(time.Time) error  { return nil }
func (a *fakeUDPApp) SetWriteDeadline(time.Time) error { return nil }
func (a *fakeUDPApp) Src() netip.AddrPort              { return a.src }
func (a *fakeUDPApp) Dst() netip.AddrPort              { return a.dst }
func (a *fakeUDPApp) send(b []byte)                    { a.in <- b }
func (a *fakeUDPApp) String() string                   { return a.src.String() + "->" + a.dst.String() }
func (a *fakeUDPApp) recv(t *testing.T) []byte         { t.Helper(); return waitChan(t, a.out) }
func (a *fakeUDPApp) quiet(t *testing.T)               { t.Helper(); expectNothing(t, a.out) }
func (a *fakeUDPApp) waitClosed(t *testing.T) {
	t.Helper()
	eventually(t, a.String()+" closed", a.isClosed)
}
func (a *fakeUDPApp) staysOpen(t *testing.T, why string) {
	t.Helper()
	stays(t, why, func() bool { return !a.isClosed() })
}

// udpEnv is a relay with fake sockets and a fake clock; the janitor never
// runs, tests sweep by hand.
type udpEnv struct {
	t       *testing.T
	clk     *clock
	d       Deps
	r       *Relay
	created chan *fakeSock
	raw     chan []byte
}

func newUDPEnv(t *testing.T, tune func(*tuning), ids ...model.LinkID) *udpEnv {
	t.Helper()
	clk := newClock()
	d := testDeps(clk, ids...)
	raw := make(chan []byte, 64)
	d.WriteRaw = func(p []byte) error {
		raw <- bytes.Clone(p)
		return nil
	}
	tn := defaultTuning()
	tn.sweepEvery = time.Hour
	if tune != nil {
		tune(&tn)
	}
	e := &udpEnv{t: t, clk: clk, d: d, created: make(chan *fakeSock, 64), raw: raw}
	e.r = newRelay(d, tn)
	e.r.listen = func(l dialer.Link) (packetConn, error) {
		s := &fakeSock{link: l.ID, in: make(chan dgram, 64), out: make(chan dgram, 256), closed: make(chan struct{})}
		e.created <- s
		return s, nil
	}
	t.Cleanup(e.r.Close)
	return e
}

// open starts a 4-tuple whose first datagram is first.
func (e *udpEnv) open(src, dst string, first []byte) *fakeUDPApp {
	a := newFakeUDPApp(src, dst)
	a.send(first)
	go e.r.handleUDP(a)
	return a
}

func (e *udpEnv) newSock(link model.LinkID) *fakeSock {
	e.t.Helper()
	s := waitChan(e.t, e.created)
	if s.link != link {
		e.t.Fatalf("socket opened on %s, want %s", s.link, link)
	}
	return s
}

func (e *udpEnv) noNewSock() {
	e.t.Helper()
	expectNothing(e.t, e.created)
}

func (e *udpEnv) sweep() { e.r.udp.sweep(e.clk.Now()) }

// expectOut reads the next datagram the relay sent through s.
func expectOut(t *testing.T, s *fakeSock, to string, data string) {
	t.Helper()
	d := waitChan(t, s.out)
	if d.addr != netip.MustParseAddrPort(to) || string(d.data) != data {
		t.Fatalf("socket %s sent %q to %v, want %q to %s", s.link, d.data, d.addr, data, to)
	}
}

func waitChan[T any](t *testing.T, c <-chan T) T {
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

func expectNothing[T any](t *testing.T, c <-chan T) {
	t.Helper()
	select {
	case v := <-c:
		t.Fatalf("unexpected %v", v)
	case <-time.After(100 * time.Millisecond):
	}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func stays(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(100 * time.Millisecond)
	for time.Now().Before(deadline) {
		if !cond() {
			t.Fatalf("%s: condition broke", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUDPMappingSharesOneSocket(t *testing.T) {
	e := newUDPEnv(t, nil, linkA, linkB)
	app1 := e.open("172.19.0.1:5000", "198.51.100.1:7000", []byte("hello"))
	sock := e.newSock(linkA) // sensitive UDP goes to S, the best link
	expectOut(t, sock, "198.51.100.1:7000", "hello")

	app2 := e.open("172.19.0.1:5000", "198.51.100.2:7000", []byte("second"))
	expectOut(t, sock, "198.51.100.2:7000", "second")
	e.noNewSock() // endpoint-independent mapping: one socket for every remote

	sock.in <- dgram{netip.MustParseAddrPort("198.51.100.2:7000"), []byte("reply2")}
	if got := app2.recv(t); string(got) != "reply2" {
		t.Fatalf("app2 got %q", got)
	}
	// Address-and-port-dependent filtering: unknown remotes are dropped.
	sock.in <- dgram{netip.MustParseAddrPort("198.51.100.3:9"), []byte("stranger")}
	sock.in <- dgram{netip.MustParseAddrPort("198.51.100.1:7001"), []byte("other port")}
	sock.in <- dgram{netip.MustParseAddrPort("198.51.100.1:7000"), []byte("reply1")}
	if got := app1.recv(t); string(got) != "reply1" {
		t.Fatalf("app1 got %q", got)
	}
	app1.quiet(t)
	app2.quiet(t)

	app1.send([]byte("more"))
	expectOut(t, sock, "198.51.100.1:7000", "more")

	eventually(t, "flow accounting", func() bool {
		flows := e.d.Stats.Flows()
		if len(flows) != 2 {
			return false
		}
		for _, f := range flows {
			if f.Proto != "udp" || f.Link != linkA || f.Class != "sensitive" || f.Src != "172.19.0.1:5000" {
				return false
			}
			switch f.Dst {
			case "198.51.100.1:7000":
				if f.TxBytes != 9 || f.RxBytes != 6 {
					return false
				}
			case "198.51.100.2:7000":
				if f.TxBytes != 6 || f.RxBytes != 6 {
					return false
				}
			default:
				return false
			}
		}
		return true
	})
}

func TestUDPSourcesHaveOwnMappings(t *testing.T) {
	e := newUDPEnv(t, nil, linkA)
	e.open("172.19.0.1:5000", "198.51.100.1:7000", []byte("a"))
	s1 := e.newSock(linkA)
	e.open("172.19.0.1:5001", "198.51.100.1:7000", []byte("b"))
	s2 := e.newSock(linkA)
	expectOut(t, s1, "198.51.100.1:7000", "a")
	expectOut(t, s2, "198.51.100.1:7000", "b")
}

func krpcPing() []byte { return []byte("d1:ad2:id20:aaaaaaaaaaaaaaaaaaaae1:q4:ping1:t2:aa1:y1:qe") }

func TestUDPP2PRemotesSpreadOverLinks(t *testing.T) {
	e := newUDPEnv(t, nil, linkA, linkB)
	r1 := e.open("172.19.0.1:6881", "198.51.100.1:6881", krpcPing())
	sockA := e.newSock(linkA)
	expectOut(t, sockA, "198.51.100.1:6881", string(krpcPing()))

	// The next remote is placed by the bulk rule: the pending flow on A
	// sends it to B.
	r2 := e.open("172.19.0.1:6881", "203.0.113.2:6881", krpcPing())
	sockB := e.newSock(linkB)
	expectOut(t, sockB, "203.0.113.2:6881", string(krpcPing()))

	// A remote keeps its link for every port.
	r1b := e.open("172.19.0.1:6881", "198.51.100.1:7000", []byte("x"))
	expectOut(t, sockA, "198.51.100.1:7000", "x")
	e.noNewSock()

	sockB.in <- dgram{netip.MustParseAddrPort("203.0.113.2:6881"), []byte("pong")}
	if got := r2.recv(t); string(got) != "pong" {
		t.Fatalf("r2 got %q", got)
	}
	// A remote answering through the other link's socket is dropped.
	sockA.in <- dgram{netip.MustParseAddrPort("203.0.113.2:6881"), []byte("wrong socket")}
	sockA.in <- dgram{netip.MustParseAddrPort("198.51.100.1:7000"), []byte("y")}
	if got := r1b.recv(t); string(got) != "y" {
		t.Fatalf("r1b got %q", got)
	}
	r1.quiet(t)
	r2.quiet(t)

	for _, f := range e.d.Stats.Flows() {
		if f.Class != "p2p" {
			t.Errorf("flow %s -> %s class %s, want p2p", f.Src, f.Dst, f.Class)
		}
	}
}

func TestUDPBecomesP2PByFanout(t *testing.T) {
	e := newUDPEnv(t, nil, linkA, linkB)
	e.open("172.19.0.1:4000", "198.51.100.1:4000", []byte("q"))
	sockA := e.newSock(linkA)
	expectOut(t, sockA, "198.51.100.1:4000", "q")
	for i := 2; i <= 16; i++ {
		dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 4000).String()
		e.open("172.19.0.1:4000", dst, []byte("q"))
		expectOut(t, sockA, dst, "q")
	}
	e.noNewSock()
	// The 17th distinct remote within 60 s makes the source P2P: from now on
	// every new remote is placed by the bulk rule, so B gets one soon. (They
	// are in another /24: the sensitive first flow bound 198.51.100.0/24 to S.)
	for i := 17; i <= 18; i++ {
		dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), 4000).String()
		e.open("172.19.0.1:4000", dst, []byte("q"))
	}
	e.newSock(linkB)
}

func TestUDPIdleTimeouts(t *testing.T) {
	e := newUDPEnv(t, nil, linkA)
	app := e.open("172.19.0.1:5000", "198.51.100.1:7000", []byte("hi"))
	sock := e.newSock(linkA)
	expectOut(t, sock, "198.51.100.1:7000", "hi")

	e.clk.Add(100 * time.Second)
	app.send([]byte("still here")) // traffic restarts the idle time
	expectOut(t, sock, "198.51.100.1:7000", "still here")
	e.clk.Add(119 * time.Second)
	e.sweep()
	app.staysOpen(t, "119 s idle")

	e.clk.Add(2 * time.Second)
	e.sweep()
	app.waitClosed(t)
	eventually(t, "flow end", func() bool { return len(e.d.Stats.Flows()) == 0 })
	if sock.isClosed() {
		t.Fatal("socket closed together with its last flow")
	}

	// The socket lingers 120 s after its last flow.
	e.clk.Add(119 * time.Second)
	e.sweep()
	stays(t, "socket linger", func() bool { return !sock.isClosed() })
	e.clk.Add(2 * time.Second)
	e.sweep()
	eventually(t, "socket close", sock.isClosed)
	if n := e.r.udp.len(); n != 0 {
		t.Fatalf("%d mappings left", n)
	}
}

func TestUDPSocketReusedWithinLinger(t *testing.T) {
	e := newUDPEnv(t, nil, linkA)
	app := e.open("172.19.0.1:5000", "198.51.100.1:7000", []byte("hi"))
	sock := e.newSock(linkA)
	expectOut(t, sock, "198.51.100.1:7000", "hi")
	e.clk.Add(121 * time.Second)
	e.sweep()
	app.waitClosed(t)

	e.clk.Add(60 * time.Second)
	e.open("172.19.0.1:5000", "198.51.100.1:7000", []byte("back"))
	expectOut(t, sock, "198.51.100.1:7000", "back") // same external port
	e.noNewSock()
}

func TestUDPQUICAndP2PTimeoutsAreShort(t *testing.T) {
	e := newUDPEnv(t, nil, linkA)
	quic := e.open("172.19.0.1:5000", "198.51.100.1:443", []byte("quic initial"))
	qs := e.newSock(linkA)
	expectOut(t, qs, "198.51.100.1:443", "quic initial")
	p2p := e.open("172.19.0.1:6881", "198.51.100.2:6881", krpcPing())
	ps := e.newSock(linkA)
	expectOut(t, ps, "198.51.100.2:6881", string(krpcPing()))

	e.clk.Add(29 * time.Second)
	e.sweep()
	quic.staysOpen(t, "29 s idle")
	e.clk.Add(2 * time.Second)
	e.sweep()
	quic.waitClosed(t)
	p2p.waitClosed(t)

	e.clk.Add(29 * time.Second)
	e.sweep()
	if qs.isClosed() || ps.isClosed() {
		t.Fatal("socket closed before its 30 s linger")
	}
	e.clk.Add(2 * time.Second)
	e.sweep()
	eventually(t, "socket close", func() bool { return qs.isClosed() && ps.isClosed() })
}

func TestUDPMappingLimitEvictsLeastRecentlyUsed(t *testing.T) {
	e := newUDPEnv(t, func(tn *tuning) { tn.maxMappings = 2 }, linkA)
	a1 := e.open("172.19.0.1:1001", "198.51.100.1:7000", []byte("1"))
	s1 := e.newSock(linkA)
	expectOut(t, s1, "198.51.100.1:7000", "1")
	e.clk.Add(time.Second)
	a2 := e.open("172.19.0.1:1002", "198.51.100.1:7000", []byte("2"))
	s2 := e.newSock(linkA)
	expectOut(t, s2, "198.51.100.1:7000", "2")
	e.clk.Add(time.Second)
	a1.send([]byte("1 again")) // a1 is now the most recent
	expectOut(t, s1, "198.51.100.1:7000", "1 again")
	e.clk.Add(time.Second)

	a3 := e.open("172.19.0.1:1003", "198.51.100.1:7000", []byte("3"))
	s3 := e.newSock(linkA)
	expectOut(t, s3, "198.51.100.1:7000", "3")
	a2.waitClosed(t)
	eventually(t, "evicted socket close", s2.isClosed)
	a1.staysOpen(t, "recent mapping")
	a3.staysOpen(t, "new mapping")
	if n := e.r.UDPEvictions(); n != 1 {
		t.Fatalf("evictions = %d, want 1", n)
	}
}

func TestUDPLinkDownMovesQUIC(t *testing.T) {
	e := newUDPEnv(t, nil, linkA, linkB)
	app := e.open("172.19.0.1:5000", "198.51.100.1:443", []byte("initial"))
	sockA := e.newSock(linkA)
	expectOut(t, sockA, "198.51.100.1:443", "initial")

	e.r.LinkDown(linkA, true)
	sockB := e.newSock(linkB)
	eventually(t, "old socket close", sockA.isClosed)
	app.staysOpen(t, "QUIC may survive a path change")

	app.send([]byte("after move"))
	expectOut(t, sockB, "198.51.100.1:443", "after move")
	sockB.in <- dgram{netip.MustParseAddrPort("198.51.100.1:443"), []byte("reply")}
	if got := app.recv(t); string(got) != "reply" {
		t.Fatalf("app got %q", got)
	}
	expectNothing(t, e.raw)
	if f := e.d.Stats.Flows(); len(f) != 1 || f[0].Link != linkB {
		t.Fatalf("flows %+v, want one on B", f)
	}
}

func TestUDPLinkDownDropsIdleQUICMapping(t *testing.T) {
	e := newUDPEnv(t, nil, linkA, linkB)
	app := e.open("172.19.0.1:5000", "198.51.100.1:443", []byte("initial"))
	sockA := e.newSock(linkA)
	expectOut(t, sockA, "198.51.100.1:443", "initial")
	e.clk.Add(31 * time.Second)
	e.sweep()
	app.waitClosed(t) // only the lingering socket is left

	// Nothing to save: no socket is opened elsewhere and the balancer is not
	// asked (a pending bulk flow would skew the next placements).
	e.r.LinkDown(linkA, true)
	eventually(t, "old socket close", sockA.isClosed)
	e.noNewSock()
	expectNothing(t, e.raw)
	if n := e.r.udp.len(); n != 0 {
		t.Fatalf("%d mappings left", n)
	}
	d := e.d.Balancer.Choose(balancer.Request{Proto: model.ProtoTCP, Dst: netip.MustParseAddrPort("203.0.113.9:443"), Class: model.ClassBulk, Key: "203.0.113.0/24"})
	if d.Link != linkA {
		t.Errorf("next bulk flow goes to %s, want A (no pending flow on B)", d.Link)
	}

	// The source's next datagram starts a fresh mapping (on B: the probe
	// above left a pending flow on A).
	e.open("172.19.0.1:5000", "198.51.100.1:443", []byte("again"))
	expectOut(t, e.newSock(linkB), "198.51.100.1:443", "again")
}

// checkPortUnreachable verifies pkt is an ICMP port unreachable to app
// quoting a datagram app -> remote.
func checkPortUnreachable(t *testing.T, pkt []byte, app, remote string) {
	t.Helper()
	ip := header.IPv4(pkt)
	if !ip.IsValid(len(pkt)) || ip.Protocol() != uint8(header.ICMPv4ProtocolNumber) {
		t.Fatalf("not an ICMP packet: % x", pkt)
	}
	msg := header.ICMPv4(ip.Payload())
	if msg.Type() != header.ICMPv4DstUnreachable || msg.Code() != header.ICMPv4PortUnreachable {
		t.Fatalf("ICMP %d/%d", msg.Type(), msg.Code())
	}
	q := header.IPv4(msg.Payload())
	udp := header.UDP(q.Payload())
	gotApp := netip.AddrPortFrom(netip.AddrFrom4(q.SourceAddress().As4()), udp.SourcePort())
	gotRemote := netip.AddrPortFrom(netip.AddrFrom4(q.DestinationAddress().As4()), udp.DestinationPort())
	if gotApp.String() != app || gotRemote.String() != remote {
		t.Fatalf("quoted %v -> %v, want %s -> %s", gotApp, gotRemote, app, remote)
	}
	if dst := netip.AddrFrom4(ip.DestinationAddress().As4()); dst != netip.MustParseAddrPort(app).Addr() {
		t.Fatalf("ICMP sent to %v", dst)
	}
}

func TestUDPLinkDownClosesOthersWithPortUnreachable(t *testing.T) {
	e := newUDPEnv(t, nil, linkA, linkB)
	a1 := e.open("172.19.0.1:5000", "198.51.100.1:7000", []byte("game"))
	sock := e.newSock(linkA)
	expectOut(t, sock, "198.51.100.1:7000", "game")
	a2 := e.open("172.19.0.1:5000", "198.51.100.2:7000", []byte("voice"))
	expectOut(t, sock, "198.51.100.2:7000", "voice")

	e.r.LinkDown(linkA, true)
	a1.waitClosed(t)
	a2.waitClosed(t)
	eventually(t, "socket close", sock.isClosed)
	got := map[string]bool{}
	for range 2 {
		pkt := waitChan(t, e.raw)
		q := header.IPv4(header.ICMPv4(header.IPv4(pkt).Payload()).Payload())
		remote := netip.AddrPortFrom(netip.AddrFrom4(q.DestinationAddress().As4()), header.UDP(q.Payload()).DestinationPort()).String()
		checkPortUnreachable(t, pkt, "172.19.0.1:5000", remote)
		got[remote] = true
	}
	if !got["198.51.100.1:7000"] || !got["198.51.100.2:7000"] {
		t.Fatalf("ICMP for %v", got)
	}
	expectNothing(t, e.raw)
	if n := e.r.udp.len(); n != 0 {
		t.Fatalf("%d mappings left", n)
	}
	eventually(t, "flows end", func() bool { return len(e.d.Stats.Flows()) == 0 })
}

func TestUDPProbeDownKeepsReceivingMappings(t *testing.T) {
	e := newUDPEnv(t, nil, linkA)
	app := e.open("172.19.0.1:5000", "198.51.100.1:7000", []byte("ping"))
	sock := e.newSock(linkA)
	expectOut(t, sock, "198.51.100.1:7000", "ping")
	sock.in <- dgram{netip.MustParseAddrPort("198.51.100.1:7000"), []byte("pong")}
	app.recv(t)

	e.clk.Add(time.Second)
	e.r.LinkDown(linkA, false)
	app.staysOpen(t, "a mapping that still receives")
	expectNothing(t, e.raw)

	e.clk.Add(2 * time.Second)
	e.r.LinkDown(linkA, false)
	app.waitClosed(t)
	checkPortUnreachable(t, waitChan(t, e.raw), "172.19.0.1:5000", "198.51.100.1:7000")
}

func TestUDPLinkDownP2POnlyItsRemotes(t *testing.T) {
	e := newUDPEnv(t, nil, linkA, linkB)
	r1 := e.open("172.19.0.1:6881", "198.51.100.1:6881", krpcPing())
	sockA := e.newSock(linkA)
	r2 := e.open("172.19.0.1:6881", "203.0.113.2:6881", krpcPing())
	sockB := e.newSock(linkB)
	expectOut(t, sockA, "198.51.100.1:6881", string(krpcPing()))
	expectOut(t, sockB, "203.0.113.2:6881", string(krpcPing()))

	e.r.LinkDown(linkA, true)
	r1.waitClosed(t)
	checkPortUnreachable(t, waitChan(t, e.raw), "172.19.0.1:6881", "198.51.100.1:6881")
	eventually(t, "socket A close", sockA.isClosed)
	r2.staysOpen(t, "remote on B")
	if sockB.isClosed() {
		t.Fatal("socket B closed")
	}
	r2.send([]byte("x"))
	expectOut(t, sockB, "203.0.113.2:6881", "x")
}

func TestUDPNoLinkAnswersPortUnreachable(t *testing.T) {
	e := newUDPEnv(t, nil) // no link is Up
	app := e.open("172.19.0.1:5000", "198.51.100.1:7000", []byte("hello"))
	app.waitClosed(t)
	checkPortUnreachable(t, waitChan(t, e.raw), "172.19.0.1:5000", "198.51.100.1:7000")
	e.noNewSock()
}

func TestUDPCloseClosesEverything(t *testing.T) {
	e := newUDPEnv(t, nil, linkA)
	app := e.open("172.19.0.1:5000", "198.51.100.1:7000", []byte("hello"))
	sock := e.newSock(linkA)
	expectOut(t, sock, "198.51.100.1:7000", "hello")
	e.r.Close()
	app.waitClosed(t)
	eventually(t, "socket close", sock.isClosed)
	expectNothing(t, e.raw) // closing is not a link failure

	late := newFakeUDPApp("172.19.0.1:5001", "198.51.100.1:7000")
	late.send([]byte("late"))
	e.r.handleUDP(late)
	late.waitClosed(t)
	e.noNewSock()
}

func TestUDPProcessListDecidesClass(t *testing.T) {
	e := newUDPEnv(t, nil, linkA, linkB)
	var mu sync.Mutex
	var ports []uint16
	e.r.d.ProcLookup = func(p model.Proto, port uint16) string {
		mu.Lock()
		ports = append(ports, port)
		mu.Unlock()
		if p != model.ProtoUDP {
			t.Errorf("ProcLookup proto %v", p)
		}
		return "torrent.exe"
	}
	e.d.Classifier.SetApps(model.Apps{Bulk: []string{"torrent.exe"}})
	app := e.open("172.19.0.1:5000", "198.51.100.1:7000", []byte("a"))
	sock := e.newSock(linkA)
	expectOut(t, sock, "198.51.100.1:7000", "a")
	e.open("172.19.0.1:5000", "198.51.100.2:7000", []byte("b"))
	expectOut(t, sock, "198.51.100.2:7000", "b")
	app.quiet(t)

	mu.Lock()
	got := slices.Clone(ports)
	mu.Unlock()
	if !slices.Equal(got, []uint16{5000}) {
		t.Errorf("ProcLookup ports %v, want once for the mapping's source port", got)
	}
	flows := e.d.Stats.Flows()
	if len(flows) != 2 {
		t.Fatalf("flows %+v", flows)
	}
	for _, f := range flows {
		if f.Process != "torrent.exe" || f.Class != "bulk" {
			t.Errorf("flow %+v, want bulk of torrent.exe (other UDP would be sensitive)", f)
		}
	}
}

// readEvent is one result of a flakySock read.
type readEvent struct {
	d   dgram
	err error
}

// flakySock is an outgoing socket whose reads can fail, as a Windows UDP
// socket does with WSAECONNRESET after an ICMP error.
type flakySock struct {
	*fakeSock
	ev chan readEvent
}

func (s *flakySock) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	select {
	case e := <-s.ev:
		if e.err != nil {
			return 0, netip.AddrPort{}, e.err
		}
		return copy(b, e.d.data), e.d.addr, nil
	case <-s.closed:
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

func TestUDPSocketReadFailures(t *testing.T) {
	e := newUDPEnv(t, nil, linkA)
	created := make(chan *flakySock, 4)
	e.r.listen = func(l dialer.Link) (packetConn, error) {
		s := &flakySock{
			fakeSock: &fakeSock{link: l.ID, in: make(chan dgram), out: make(chan dgram, 64), closed: make(chan struct{})},
			ev:       make(chan readEvent),
		}
		created <- s
		return s, nil
	}
	app := e.open("172.19.0.1:5000", "198.51.100.1:7000", []byte("hi"))
	sock := waitChan(t, created)
	expectOut(t, sock.fakeSock, "198.51.100.1:7000", "hi")

	reset := errors.New("wsarecvfrom: An existing connection was forcibly closed by the remote host.")
	remote := netip.MustParseAddrPort("198.51.100.1:7000")
	push := func(ev readEvent) {
		select {
		case sock.ev <- ev:
		case <-time.After(3 * time.Second):
			t.Fatal("socket reader stopped reading")
		}
	}
	// Single receive errors are expected and ignored.
	for range 5 {
		push(readEvent{err: reset})
	}
	push(readEvent{d: dgram{remote, []byte("reply")}})
	if got := app.recv(t); string(got) != "reply" {
		t.Fatalf("app got %q", got)
	}
	// A socket that keeps failing is closed together with its 4-tuples.
	for range maxReadFailures + 1 {
		if app.isClosed() {
			break
		}
		select {
		case sock.ev <- readEvent{err: reset}:
		case <-sock.closed:
		}
	}
	app.waitClosed(t)
	eventually(t, "socket close", sock.isClosed)
	eventually(t, "flow end", func() bool { return len(e.d.Stats.Flows()) == 0 })

	// The next 4-tuple of the source opens a fresh socket.
	e.open("172.19.0.1:5000", "198.51.100.1:7000", []byte("again"))
	expectOut(t, waitChan(t, created).fakeSock, "198.51.100.1:7000", "again")
}
