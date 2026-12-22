package relay

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/dnsproxy"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

// rewriteSock is an outgoing UDP socket on loopback that stands for a
// socket on a real link: datagrams to a remote go to its loopback stand-in
// and come back under the remote's address.
type rewriteSock struct {
	*net.UDPConn
	mu   sync.Mutex
	to   map[netip.AddrPort]netip.AddrPort
	from map[netip.AddrPort]netip.AddrPort
}

func newRewriteSock(c *net.UDPConn, remote, standIn netip.AddrPort) *rewriteSock {
	return &rewriteSock{
		UDPConn: c,
		to:      map[netip.AddrPort]netip.AddrPort{remote: standIn},
		from:    map[netip.AddrPort]netip.AddrPort{standIn: remote},
	}
}

func (s *rewriteSock) WriteToUDPAddrPort(b []byte, a netip.AddrPort) (int, error) {
	s.mu.Lock()
	if r, ok := s.to[a]; ok {
		a = r
	}
	s.mu.Unlock()
	return s.UDPConn.WriteToUDPAddrPort(b, a)
}

func (s *rewriteSock) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	n, a, err := s.UDPConn.ReadFromUDPAddrPort(b)
	a = normAP(a)
	s.mu.Lock()
	if r, ok := s.from[a]; ok {
		a = r
	}
	s.mu.Unlock()
	return n, a, err
}

// udpEcho runs a loopback UDP echo server.
func udpEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			c.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return normAP(c.LocalAddr().(*net.UDPAddr).AddrPort())
}

func TestUDPEndToEndAndPortUnreachable(t *testing.T) {
	h := newHarness(t, nil, linkA)
	remote := netip.MustParseAddrPort("198.51.100.7:7000")
	standIn := udpEcho(t)
	h.r.listen = func(l dialer.Link) (packetConn, error) {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, err
		}
		return newRewriteSock(c, remote, standIn), nil
	}

	c := h.udpApp(remote.String())
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, c, 4); got != "ping" {
		t.Fatalf("echo %q", got)
	}

	// The ICMP port unreachable of a link failure reaches the app's socket.
	h.r.LinkDown(linkA, true)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 16)
	_, err := c.Read(buf)
	var ne net.Error
	if err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("app read after the link failed = %v, want connection refused", err)
	}
}

func dnsQuery(t *testing.T) []byte {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(model.WatchdogDNSName+".", dns.TypeA)
	b, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func checkWatchdogAnswer(t *testing.T, wire []byte) {
	t.Helper()
	m := new(dns.Msg)
	if err := m.Unpack(wire); err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if len(m.Answer) != 1 {
		t.Fatalf("answer %v", m)
	}
	if a, ok := m.Answer[0].(*dns.A); !ok || a.A.String() != "192.0.2.1" {
		t.Fatalf("answer %v", m.Answer[0])
	}
}

func TestDNSPort53GoesToDNSServer(t *testing.T) {
	h := newHarness(t, nil, linkA)
	h.r.d.DNS = dnsproxy.New(dnsproxy.Options{})

	u := h.udpApp("172.19.0.2:53")
	u.Write(dnsQuery(t))
	u.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 512)
	n, err := u.Read(buf)
	if err != nil {
		t.Fatalf("udp answer: %v", err)
	}
	checkWatchdogAnswer(t, buf[:n])

	c := h.mustDialApp("172.19.0.2:53")
	q := dnsQuery(t)
	c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		t.Fatalf("tcp answer: %v", err)
	}
	ans := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, ans); err != nil {
		t.Fatalf("tcp answer: %v", err)
	}
	checkWatchdogAnswer(t, ans)

	if d := h.dialed(); len(d) != 0 {
		t.Errorf("DNS flows were dialled through %v", d)
	}
	if f := h.d.Stats.Flows(); len(f) != 0 {
		t.Errorf("DNS flows in the flow list: %+v", f)
	}
}

func TestDNSWithoutServerIsRefused(t *testing.T) {
	h := newHarness(t, nil, linkA)
	if c, err := h.dialApp("172.19.0.2:53"); err == nil {
		c.Close()
		t.Fatal("TCP 53 accepted without a DNS server")
	}
}
