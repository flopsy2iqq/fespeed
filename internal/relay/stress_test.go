package relay

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"

	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

// relayGoroutines returns the stacks of goroutines running relay code.
func relayGoroutines() []string {
	buf := make([]byte, 4<<20)
	buf = buf[:runtime.Stack(buf, true)]
	var out []string
	for _, g := range strings.Split(string(buf), "\n\n") {
		for _, fn := range []string{"relay.(*Relay)", "relay.(*tcpSession)", "relay.(*udpSocket)", "relay.(*udpTuple)", "relay.(*udpMapping)", "relay.(*udpTable)"} {
			if strings.Contains(g, fn) {
				out = append(out, g)
				break
			}
		}
	}
	return out
}

// expectNoRelayGoroutines waits until every relay goroutine has exited.
func expectNoRelayGoroutines(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		left := relayGoroutines()
		if len(left) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d relay goroutines left after Close:\n%s", len(left), strings.Join(left, "\n\n"))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestTCPConcurrentFlowsLinkDownAndClose(t *testing.T) {
	h := newHarness(t, nil, linkA, linkB)
	h.target(linkA, startServer(t, echo))
	h.target(linkB, startServer(t, echo))

	const n = 24
	conns := make([]*gonet.TCPConn, n)
	t.Cleanup(func() {
		for _, c := range conns {
			if c != nil {
				c.Close()
			}
		}
	})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dst := fmt.Sprintf("203.0.113.%d:%d", 1+i, 5000+i%3)
			if i%2 == 0 {
				dst = fmt.Sprintf("198.51.100.%d:443", 1+i) // accept-first
			}
			c, err := h.dialApp(dst)
			if err != nil {
				t.Errorf("dial %s: %v", dst, err)
				return
			}
			conns[i] = c
			msg := []byte(fmt.Sprintf("flow %02d", i))
			c.Write(msg)
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil || string(got) != string(msg) {
				t.Errorf("flow %d echo %q, %v", i, got, err)
			}
			c.SetReadDeadline(time.Time{})
		}()
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}
	if f := h.d.Stats.Flows(); len(f) != n {
		t.Fatalf("%d flows, want %d", len(f), n)
	}

	// Traffic keeps going while A fails and the relay closes. Every flow must
	// end with a reset, never with a FIN or a stall.
	ends := make([]error, n)
	var traffic sync.WaitGroup
	for i, c := range conns {
		traffic.Add(1)
		go func() {
			defer traffic.Done()
			buf := make([]byte, 64)
			for {
				if _, err := c.Write([]byte("x")); err != nil {
					ends[i] = err
					return
				}
				c.SetReadDeadline(time.Now().Add(3 * time.Second))
				if _, err := c.Read(buf); err != nil {
					ends[i] = err
					return
				}
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	down := make(chan struct{})
	go func() {
		defer close(down)
		h.r.LinkDown(linkA, true)
	}()
	h.r.Close()
	<-down
	traffic.Wait()
	for i, err := range ends {
		var ne net.Error
		if errors.Is(err, io.EOF) || errors.As(err, &ne) && ne.Timeout() {
			t.Errorf("flow %d ended with %v, want a reset", i, err)
		}
	}
	eventually(t, "no flows", func() bool { return len(h.d.Stats.Flows()) == 0 })
	expectNoRelayGoroutines(t)
}

// sinkSock is an outgoing socket that swallows writes and never receives.
type sinkSock struct {
	link   model.LinkID
	sent   atomic.Int64
	closed chan struct{}
	once   sync.Once
}

func (s *sinkSock) ReadFromUDPAddrPort([]byte) (int, netip.AddrPort, error) {
	<-s.closed
	return 0, netip.AddrPort{}, net.ErrClosed
}

func (s *sinkSock) WriteToUDPAddrPort(b []byte, _ netip.AddrPort) (int, error) {
	select {
	case <-s.closed:
		return 0, net.ErrClosed
	default:
	}
	s.sent.Add(1)
	return len(b), nil
}

func (s *sinkSock) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func (s *sinkSock) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

func TestUDPConcurrentChurn(t *testing.T) {
	e := newUDPEnv(t, func(tn *tuning) { tn.maxMappings = 3 }, linkA, linkB)
	var icmp atomic.Int64
	e.r.d.WriteRaw = func([]byte) error { icmp.Add(1); return nil }
	var mu sync.Mutex
	var socks []*sinkSock
	var apps []*fakeUDPApp
	e.r.listen = func(l dialer.Link) (packetConn, error) {
		s := &sinkSock{link: l.ID, closed: make(chan struct{})}
		mu.Lock()
		socks = append(socks, s)
		mu.Unlock()
		return s, nil
	}

	var wg sync.WaitGroup
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 40 {
				// Every 4-tuple is opened once (gVisor never has two live
				// conns for one 4-tuple); the sources are shared by the
				// workers in pairs.
				src := fmt.Sprintf("172.19.0.1:%d", 5000+w/2*10+i%4)
				port := 7000 + w*100 + i
				if i%5 == 0 {
					port = 443
				}
				dst := fmt.Sprintf("198.51.%d.%d:%d", 100+w, 1+i, port)
				a := e.open(src, dst, []byte("first"))
				a.send([]byte("second"))
				mu.Lock()
				apps = append(apps, a)
				mu.Unlock()
			}
		}()
	}
	churn := make(chan struct{})
	go func() {
		defer close(churn)
		for k := range 60 {
			e.clk.Add(7 * time.Second)
			e.sweep()
			switch k % 10 {
			case 3:
				e.r.LinkDown(linkA, k%20 == 3)
			case 7:
				e.r.LinkDown(linkB, false)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	wg.Wait()
	<-churn
	if n := e.r.udp.len(); n > 3 {
		t.Errorf("%d mappings, limit 3", n)
	}
	e.r.Close()

	mu.Lock()
	defer mu.Unlock()
	for _, a := range apps {
		a.waitClosed(t)
	}
	for _, s := range socks {
		if !s.isClosed() {
			t.Errorf("socket on %s left open", s.link)
		}
	}
	if n := e.r.udp.len(); n != 0 {
		t.Errorf("%d mappings left", n)
	}
	eventually(t, "no flows", func() bool { return len(e.d.Stats.Flows()) == 0 })
	expectNoRelayGoroutines(t)
	t.Logf("%d sockets, %d evictions, %d ICMP errors", len(socks), e.r.UDPEvictions(), icmp.Load())
}
