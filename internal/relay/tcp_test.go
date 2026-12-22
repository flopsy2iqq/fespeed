package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/balancer"
	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/stats"
)

func shortWatchdog(d time.Duration) func(*tuning) {
	return func(tn *tuning) { tn.watchdog = func(time.Duration) time.Duration { return d } }
}

func TestTCPEndToEnd(t *testing.T) {
	h := newHarness(t, nil, linkA)
	h.target(linkA, startServer(t, echo))

	c := h.mustDialApp("198.51.100.7:5000")
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, c, 5); got != "hello" {
		t.Fatalf("echo %q", got)
	}
	eventually(t, "flow accounting", func() bool {
		f := h.d.Stats.Flows()
		return len(f) == 1 && f[0].Proto == "tcp" && f[0].Link == linkA && f[0].Class == "bulk" &&
			f[0].Src == "172.19.0.1:"+portOf(c.LocalAddr()) && f[0].Dst == "198.51.100.7:5000" &&
			f[0].TxBytes == 5 && f[0].RxBytes == 5
	})

	big := make([]byte, 256<<10)
	rand.Read(big)
	go func() {
		c.Write(big)
		c.CloseWrite()
	}()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, big) {
		t.Fatalf("echo of %d bytes came back as %d bytes", len(big), len(got))
	}
	eventually(t, "flow end", func() bool { return len(h.d.Stats.Flows()) == 0 })
	if _, successes := h.d.Health.(*recHealth).get(); !slices.Equal(successes, []model.LinkID{linkA}) {
		t.Errorf("connect successes %v, want A", successes)
	}
}

func portOf(a net.Addr) string {
	_, p, _ := net.SplitHostPort(a.String())
	return p
}

func TestTCPRefusedAnswersSYNWithReset(t *testing.T) {
	h := newHarness(t, nil, linkA, linkB)
	h.target(linkA, closedPort(t))
	h.target(linkB, startServer(t, echo))
	if c, err := h.dialApp("198.51.100.7:5000"); err == nil {
		c.Close()
		t.Fatal("app connected although the destination refused")
	}
	// A refusal is final: no other link is tried, and the link answered.
	if d := h.dialed(); !slices.Equal(d, []model.LinkID{linkA}) {
		t.Errorf("dialled %v, want only A", d)
	}
	timeouts, successes := h.d.Health.(*recHealth).get()
	if len(timeouts) != 0 || !slices.Equal(successes, []model.LinkID{linkA}) {
		t.Errorf("timeouts %v successes %v", timeouts, successes)
	}
}

func TestTCPNoCandidateRejects(t *testing.T) {
	h := newHarness(t, nil) // no link
	if c, err := h.dialApp("198.51.100.7:5000"); err == nil {
		c.Close()
		t.Fatal("app connected without any link")
	}
	if d := h.dialed(); len(d) != 0 {
		t.Errorf("dialled %v", d)
	}
}

func TestTCPRetryableFailureMovesToNextLink(t *testing.T) {
	h := newHarness(t, nil, linkA, linkB)
	// A has no target: its attempt fails retryably, B connects.
	h.target(linkB, startServer(t, echo))
	c := h.mustDialApp("198.51.100.7:5000")
	c.Write([]byte("x"))
	if got := readN(t, c, 1); got != "x" {
		t.Fatalf("echo %q", got)
	}
	timeouts, successes := h.d.Health.(*recHealth).get()
	if !slices.Equal(timeouts, []model.LinkID{linkA}) || !slices.Equal(successes, []model.LinkID{linkB}) {
		t.Errorf("timeouts %v successes %v, want A / B", timeouts, successes)
	}
}

func TestTCPSniffNamesFlowAndBindsSite(t *testing.T) {
	h := newHarness(t, nil, linkA, linkB)
	gotA, gotB := make(chan []byte, 4), make(chan []byte, 4)
	h.target(linkA, helloServer(t, gotA, answer("A")))
	h.target(linkB, helloServer(t, gotB, answer("B")))

	hello := clientHello("www.example.com", false, 0)
	c := h.mustDialApp("198.51.100.7:443") // accept-first: the handshake completes at once
	if _, err := c.Write(hello); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, c, 1); got != "A" {
		t.Fatalf("first flow answered by %q, want A", got)
	}
	if got := waitChan(t, gotA); !bytes.Equal(got, hello) {
		t.Fatal("server A did not get the sniffed ClientHello")
	}
	if name, ok := h.d.Names.Lookup(netip.MustParseAddrPort("198.51.100.7:443")); !ok || name != "www.example.com" {
		t.Errorf("learned name %q %v", name, ok)
	}
	if f := h.d.Stats.Flows(); len(f) != 1 || f[0].Host != "www.example.com" || f[0].Link != linkA {
		t.Errorf("flows %+v", f)
	}

	// The first byte through A bound example.com to A: another host of the
	// site goes there although the pending flow on A would send it to B.
	c2 := h.mustDialApp("198.51.100.99:443")
	c2.Write(clientHello("api.example.com", false, 0))
	if got := readN(t, c2, 1); got != "A" {
		t.Fatalf("second flow answered by %q, want A (binding)", got)
	}
	// An unrelated site is placed by the bulk rule: B.
	c3 := h.mustDialApp("198.51.100.150:443")
	c3.Write(clientHello("other.org", false, 0))
	if got := readN(t, c3, 1); got != "B" {
		t.Fatalf("third flow answered by %q, want B", got)
	}
}

func TestTCPWatchdogRedialsWhenSilent(t *testing.T) {
	for _, port := range []string{"443", "5000"} { // accept-first and dial-first paths
		t.Run(port, func(t *testing.T) {
			h := newHarness(t, shortWatchdog(300*time.Millisecond), linkA, linkB)
			gotA, gotB := make(chan []byte, 1), make(chan []byte, 1)
			h.target(linkA, helloServer(t, gotA, silent))
			h.target(linkB, helloServer(t, gotB, answer("B")))

			hello := clientHello("www.example.com", false, 0)
			c := h.mustDialApp("198.51.100.7:" + port)
			c.Write(hello)
			if got := readN(t, c, 1); got != "B" {
				t.Fatalf("answered by %q, want B", got)
			}
			if !bytes.Equal(waitChan(t, gotA), hello) || !bytes.Equal(waitChan(t, gotB), hello) {
				t.Fatal("the ClientHello was not replayed unchanged")
			}
			c.Write([]byte("more"))
			if got := readN(t, c, 4); got != "more" {
				t.Fatalf("after redial: %q", got)
			}
			if f := h.d.Stats.Flows(); len(f) != 1 || f[0].Link != linkB {
				t.Errorf("flows %+v, want one on B", f)
			}
			// (key, A) is penalised: A is not chosen for the site.
			key := "198.51.100.0/24"
			if port == "443" {
				key = "example.com"
			}
			d := h.d.Balancer.Choose(balancer.Request{Proto: model.ProtoTCP, Dst: netip.MustParseAddrPort("198.51.100.8:443"), Class: model.ClassBulk, Key: key})
			if d.Link != linkB {
				t.Errorf("after the penalty %s goes to %s", key, d.Link)
			}
		})
	}
}

func TestTCPWatchdogRedialsWhenServerCloses(t *testing.T) {
	for name, end := range map[string]func(c *net.TCPConn){
		"fin": func(c *net.TCPConn) {},
		"rst": func(c *net.TCPConn) { c.SetLinger(0) },
	} {
		t.Run(name, func(t *testing.T) {
			// The watchdog time is long: the early end alone must trigger.
			h := newHarness(t, shortWatchdog(10*time.Second), linkA, linkB)
			gotA, gotB := make(chan []byte, 1), make(chan []byte, 1)
			h.target(linkA, helloServer(t, gotA, end))
			h.target(linkB, helloServer(t, gotB, answer("B")))
			c := h.mustDialApp("198.51.100.7:443")
			c.Write(clientHello("www.example.com", false, 0))
			if got := readN(t, c, 1); got != "B" {
				t.Fatalf("answered by %q, want B", got)
			}
		})
	}
}

func TestTCPWatchdogSplitClientHello(t *testing.T) {
	h := newHarness(t, shortWatchdog(300*time.Millisecond), linkA, linkB)
	gotA, gotB := make(chan []byte, 1), make(chan []byte, 1)
	h.target(linkA, helloServer(t, gotA, silent))
	h.target(linkB, helloServer(t, gotB, answer("B")))
	hello := clientHello("www.example.com", false, 3000) // two segments, like a post-quantum hello
	c := h.mustDialApp("198.51.100.7:5000")
	c.Write(hello[:1000])
	time.Sleep(50 * time.Millisecond)
	c.Write(hello[1000:])
	if got := readN(t, c, 1); got != "B" {
		t.Fatalf("answered by %q, want B", got)
	}
	if !bytes.Equal(waitChan(t, gotB), hello) {
		t.Fatal("B did not get the whole ClientHello")
	}
	if name, ok := h.d.Names.Lookup(netip.MustParseAddrPort("198.51.100.7:5000")); !ok || name != "www.example.com" {
		t.Errorf("SNI not learned on the dial-first path: %q %v", name, ok)
	}
}

func TestTCPNoWatchdogForOtherFirstBytes(t *testing.T) {
	for name, first := range map[string][]byte{
		"0-RTT": clientHello("www.example.com", true, 0),
		"http":  []byte("GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, shortWatchdog(200*time.Millisecond), linkA, linkB)
			var acceptedB atomic.Int32
			h.target(linkA, startServer(t, silent))
			h.target(linkB, startServer(t, func(c *net.TCPConn) { acceptedB.Add(1); silent(c) }))
			c := h.mustDialApp("198.51.100.7:5000")
			c.Write(first)
			expectOpen(t, c, 600*time.Millisecond)
			if n := acceptedB.Load(); n != 0 {
				t.Fatalf("B dialled %d times", n)
			}
		})
	}
}

func TestTCPNoWatchdogWithoutAlternative(t *testing.T) {
	h := newHarness(t, shortWatchdog(200*time.Millisecond), linkA)
	got := make(chan []byte, 1)
	h.target(linkA, helloServer(t, got, silent))
	c := h.mustDialApp("198.51.100.7:443")
	c.Write(clientHello("www.example.com", false, 0))
	waitChan(t, got)
	expectOpen(t, c, 600*time.Millisecond)
}

func TestTCPWatchdogRedialFailureResetsApp(t *testing.T) {
	h := newHarness(t, shortWatchdog(200*time.Millisecond), linkA, linkB)
	got := make(chan []byte, 1)
	h.target(linkA, helloServer(t, got, silent))
	h.target(linkB, closedPort(t))
	c := h.mustDialApp("198.51.100.7:443")
	c.Write(clientHello("www.example.com", false, 0))
	expectReset(t, c)
}

func TestTCPServerFirstProtocolIsNotHeldBack(t *testing.T) {
	h := newHarness(t, func(tn *tuning) { tn.firstSettle = 5 * time.Second }, linkA)
	h.target(linkA, startServer(t, func(c *net.TCPConn) {
		defer c.Close()
		c.Write([]byte("220 ready\r\n"))
		io.Copy(c, c)
	}))
	c := h.mustDialApp("198.51.100.7:25")
	start := time.Now()
	if got := readN(t, c, 11); got != "220 ready\r\n" {
		t.Fatalf("banner %q", got)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("banner took %v", d)
	}
	c.Write([]byte("EHLO x\r\n"))
	if got := readN(t, c, 8); got != "EHLO x\r\n" {
		t.Fatalf("echo %q", got)
	}
}

func TestTCPHalfClose(t *testing.T) {
	h := newHarness(t, nil, linkA)
	h.target(linkA, startServer(t, func(c *net.TCPConn) {
		defer c.Close()
		io.Copy(io.Discard, c) // until the app's FIN
		c.Write([]byte("bye"))
	}))
	c := h.mustDialApp("198.51.100.7:5000")
	c.Write([]byte("data"))
	c.CloseWrite()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "bye" {
		t.Fatalf("ReadAll = %q, %v", got, err)
	}
}

func TestTCPServerResetResetsApp(t *testing.T) {
	h := newHarness(t, nil, linkA)
	h.target(linkA, startServer(t, func(c *net.TCPConn) {
		buf := make([]byte, 1)
		c.Read(buf)
		c.SetLinger(0)
		c.Close()
	}))
	c := h.mustDialApp("198.51.100.7:5000")
	c.Write([]byte("x"))
	expectReset(t, c)
}

func TestTCPLinkDownOSResetsEveryFlow(t *testing.T) {
	h := newHarness(t, nil, linkA, linkB)
	h.target(linkA, startServer(t, echo))
	h.target(linkB, startServer(t, echo))
	c := h.mustDialApp("198.51.100.7:5000")
	c.Write([]byte("x"))
	readN(t, c, 1)
	// Another /24 (the first flow bound its own): the pending flow on A sends it to B.
	other := h.mustDialApp("203.0.113.8:5000")
	other.Write([]byte("y"))
	readN(t, other, 1)

	h.r.LinkDown(linkA, true)
	expectReset(t, c)
	other.Write([]byte("z"))
	if got := readN(t, other, 1); got != "z" {
		t.Fatalf("flow on B: %q", got)
	}
	eventually(t, "flow on A ends", func() bool {
		f := h.d.Stats.Flows()
		return len(f) == 1 && f[0].Link == linkB
	})
}

func TestTCPLinkDownByProbesKeepsReceivingFlows(t *testing.T) {
	h := newHarness(t, nil, linkA)
	h.target(linkA, startServer(t, echo))
	live := h.mustDialApp("198.51.100.7:5000")
	live.Write([]byte("x"))
	readN(t, live, 1) // received at the fake time t0
	idle := h.mustDialApp("198.51.100.8:5000")
	eventually(t, "two flows", func() bool { return len(h.d.Stats.Flows()) == 2 })

	h.clk.Add(time.Second)
	h.r.LinkDown(linkA, false)
	expectReset(t, idle) // never received anything
	live.Write([]byte("y"))
	if got := readN(t, live, 1); got != "y" {
		t.Fatalf("live flow: %q", got)
	}

	h.clk.Add(2 * time.Second)
	h.r.LinkDown(linkA, false)
	expectReset(t, live)
}

func TestTCPCloseResetsFlows(t *testing.T) {
	h := newHarness(t, nil, linkA)
	h.target(linkA, startServer(t, echo))
	c := h.mustDialApp("198.51.100.7:5000")
	c.Write([]byte("x"))
	readN(t, c, 1)
	h.r.Close()
	expectReset(t, c)
	if c2, err := h.dialApp("198.51.100.7:5000"); err == nil {
		c2.Close()
		t.Fatal("a closed relay accepted a flow")
	}
}

func TestTCPAcceptFirstDialFailureResetsApp(t *testing.T) {
	h := newHarness(t, nil, linkA)
	h.target(linkA, closedPort(t))
	// Port 443 with an unknown name: the handshake completes before the dial,
	// so the refusal can only reach the app as a RST (spec 6.4).
	c := h.mustDialApp("198.51.100.7:443")
	c.Write(clientHello("www.example.com", false, 0))
	expectReset(t, c)
	if d := h.dialed(); !slices.Equal(d, []model.LinkID{linkA}) {
		t.Errorf("dialled %v, want A once", d)
	}
}

func TestTCPSniffHTTPHost(t *testing.T) {
	h := newHarness(t, nil, linkA)
	h.target(linkA, startServer(t, echo))
	req := "GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"
	c := h.mustDialApp("198.51.100.7:80")
	c.Write([]byte(req))
	if got := readN(t, c, len(req)); got != req {
		t.Fatalf("echo %q", got)
	}
	if name, ok := h.d.Names.Lookup(netip.MustParseAddrPort("198.51.100.7:80")); !ok || name != "www.example.com" {
		t.Errorf("learned name %q %v", name, ok)
	}
	if f := h.d.Stats.Flows(); len(f) != 1 || f[0].Host != "www.example.com" {
		t.Errorf("flows %+v", f)
	}
}

func TestTCPProcessListDecidesClass(t *testing.T) {
	h := newHarness(t, nil, linkA, linkB)
	h.target(linkA, closedPort(t))
	h.target(linkB, closedPort(t))
	var lookups atomic.Int32
	h.r.d.ProcLookup = func(p model.Proto, port uint16) string {
		lookups.Add(1)
		if p != model.ProtoTCP || port == 0 {
			t.Errorf("ProcLookup(%v, %d)", p, port)
		}
		return "game.exe"
	}
	// Without a list the flow is bulk: port 443 with an unknown name is
	// sniffed, so the app connects before the dial and is reset afterwards.
	c := h.mustDialApp("198.51.100.7:443")
	expectReset(t, c)

	// A sensitive process needs no name: dial-first, the refusal answers the SYN.
	h.d.Classifier.SetApps(model.Apps{Sensitive: []string{"game.exe"}})
	if c, err := h.dialApp("198.51.100.8:443"); err == nil {
		c.Close()
		t.Fatal("a sensitive flow was accepted before its dial")
	}
	if lookups.Load() != 2 {
		t.Errorf("ProcLookup called %d times, want 2", lookups.Load())
	}

	// The flow carries the process and the class it got from it.
	h.target(linkA, startServer(t, echo))
	h.target(linkB, startServer(t, echo))
	ok := h.mustDialApp("198.51.100.9:5000")
	ok.Write([]byte("x"))
	readN(t, ok, 1)
	if f := h.d.Stats.Flows(); len(f) != 1 || f[0].Process != "game.exe" || f[0].Class != "sensitive" {
		t.Errorf("flows %+v, want one sensitive flow of game.exe", f)
	}
}

func TestTCPServerHalfCloseFirst(t *testing.T) {
	h := newHarness(t, nil, linkA)
	got := make(chan string, 1)
	h.target(linkA, startServer(t, func(c *net.TCPConn) {
		defer c.Close()
		c.Write([]byte("hi"))
		c.CloseWrite()
		b, _ := io.ReadAll(c) // until the app's FIN
		got <- string(b)
	}))
	c := h.mustDialApp("198.51.100.7:5000")
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "hi" {
		t.Fatalf("ReadAll = %q, %v", b, err)
	}
	// The app keeps sending after the server's FIN.
	c.Write([]byte("after"))
	c.CloseWrite()
	if s := waitChan(t, got); s != "after" {
		t.Fatalf("server got %q", s)
	}
}

func TestTCPCloseDuringDial(t *testing.T) {
	h := newHarness(t, nil, linkA)
	started := make(chan struct{}, 1)
	h.r.dial = func(ctx context.Context, _ netip.AddrPort, _ []dialer.Attempt, _ time.Duration) (dialer.Result, error) {
		started <- struct{}{}
		<-ctx.Done()
		return dialer.Result{}, ctx.Err()
	}
	errc := make(chan error, 1)
	go func() {
		c, err := h.dialApp("198.51.100.7:5000")
		if err == nil {
			c.Close()
		}
		errc <- err
	}()
	waitChan(t, started)
	t0 := time.Now()
	h.r.Close()
	if d := time.Since(t0); d > time.Second {
		t.Errorf("Close took %v with a dial in progress", d)
	}
	if err := waitChan(t, errc); err == nil {
		t.Error("the app connected while the relay closed")
	}
}

// expectGoneFrom waits until no flow is left on link nor anywhere else.
func expectGoneFrom(t *testing.T, h *harness, link model.LinkID) {
	t.Helper()
	eventually(t, "no flow on the gone source", func() bool {
		return len(h.d.Stats.FlowsOn(link)) == 0 && len(h.d.Stats.Flows()) == 0
	})
}

// A dial that ends after its source went away must not leave a flow on it.
// The engine publishes the new source view and then calls LinkDown once,
// which resets only the flows registered at that moment (spec 6.12).
func TestTCPSourceGoneDuringDialResetsFlow(t *testing.T) {
	for _, tc := range []struct {
		name string
		port string
		gone func(s *fakeSource)
	}{
		{"removed/dial-first", "5000", func(s *fakeSource) { s.remove(linkA) }},
		{"removed/accept-first", "443", func(s *fakeSource) { s.remove(linkA) }},
		{"readdressed", "5000", func(s *fakeSource) {
			s.set(dialer.Link{ID: linkA, IPv4: netip.MustParseAddr("127.0.0.2"), IfIndex: loopbackIndex()})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, nil, linkA, linkB)
			h.target(linkA, startServer(t, echo))
			h.target(linkB, startServer(t, echo))
			held, release := h.holdDial(1)
			conns := make(chan net.Conn, 1)
			go func() {
				c, err := h.dialApp("198.51.100.7:" + tc.port)
				if err != nil {
					conns <- nil // reset before the handshake completed
					return
				}
				conns <- c
			}()

			waitChan(t, held)
			tc.gone(h.d.Sources.(*fakeSource))
			h.r.LinkDown(linkA, true)
			close(release)

			// No write before the read: gVisor reports a reset once, and a
			// failed write would leave the read only an EOF.
			if c := waitChan(t, conns); c != nil {
				defer c.Close()
				expectReset(t, c)
			}
			expectGoneFrom(t, h, linkA)
		})
	}
}

// The watchdog's redial through another link must not leave the flow on a
// source that went away while that dial ran: LinkDown found the flow still
// on the first link.
func TestTCPSourceGoneDuringRedialResetsFlow(t *testing.T) {
	h := newHarness(t, shortWatchdog(300*time.Millisecond), linkA, linkB)
	gotA, gotB := make(chan []byte, 1), make(chan []byte, 1)
	h.target(linkA, helloServer(t, gotA, silent))
	h.target(linkB, helloServer(t, gotB, answer("B")))
	held, release := h.holdDial(2) // the first dial goes to A, the redial to B

	c := h.mustDialApp("198.51.100.7:443")
	c.Write(clientHello("www.example.com", false, 0))
	waitChan(t, held)
	h.d.Sources.(*fakeSource).remove(linkB)
	h.r.LinkDown(linkB, true)
	close(release)

	expectReset(t, c)
	expectGoneFrom(t, h, linkB)
}

// busyOn makes link look busy: it received within busyRx.
func busyOn(h *harness, link model.LinkID) {
	f := h.d.Stats.StartFlow(stats.FlowMeta{Proto: model.ProtoTCP, Link: link, Class: model.ClassBulk})
	h.t.Cleanup(f.End)
	f.AddRx(1500)
}

// answerAfter sends name after d, then echoes: a ServerHello stuck in a queue.
func answerAfter(d time.Duration, name string) func(c *net.TCPConn) {
	return func(c *net.TCPConn) {
		time.Sleep(d)
		c.Write([]byte(name))
		io.Copy(c, c)
	}
}

// TestTCPWatchdogWaitsLongerOnABusyLink: on a link that is receiving other
// traffic a slow first response is a queue, not a block, and is waited for.
func TestTCPWatchdogWaitsLongerOnABusyLink(t *testing.T) {
	h := newHarness(t, func(tn *tuning) {
		tn.watchdog = func(time.Duration) time.Duration { return 300 * time.Millisecond }
		tn.busyWait = 3 * time.Second
	}, linkA, linkB)
	gotA, gotB := make(chan []byte, 1), make(chan []byte, 1)
	h.target(linkA, helloServer(t, gotA, answerAfter(time.Second, "A")))
	h.target(linkB, helloServer(t, gotB, answer("B")))
	busyOn(h, linkA)

	c := h.mustDialApp("198.51.100.7:5000")
	c.Write(clientHello("www.example.com", false, 0))
	if got := readN(t, c, 1); got != "A" {
		t.Fatalf("answered by %q, want the busy link A after its queue", got)
	}
}

// TestTCPWatchdogBusyLinkStillRedials: a busy link that stays silent past
// the longer wait is still redialled around.
func TestTCPWatchdogBusyLinkStillRedials(t *testing.T) {
	h := newHarness(t, func(tn *tuning) {
		tn.watchdog = func(time.Duration) time.Duration { return 200 * time.Millisecond }
		tn.busyWait = 400 * time.Millisecond
	}, linkA, linkB)
	h.target(linkA, helloServer(t, make(chan []byte, 1), silent))
	h.target(linkB, helloServer(t, make(chan []byte, 1), answer("B")))
	busyOn(h, linkA)
	c := h.mustDialApp("198.51.100.7:5000")
	c.Write(clientHello("www.example.com", false, 0))
	if got := readN(t, c, 1); got != "B" {
		t.Fatalf("answered by %q, want B", got)
	}
}

// TestStrikeSecondWithinTTL: the penalty of a busy link comes with the second
// silent first response of the same site within strikeTTL.
func TestStrikeSecondWithinTTL(t *testing.T) {
	clk := newClock()
	r := newRelay(Deps{Now: clk.Now}, defaultTuning())
	t.Cleanup(r.Close)
	if r.strike("example.com", linkA) {
		t.Fatal("the first strike must not penalise")
	}
	if r.strike("example.com", linkB) || r.strike("other.com", linkA) {
		t.Fatal("strikes of another link or site must not count")
	}
	if !r.strike("example.com", linkA) {
		t.Fatal("the second strike within strikeTTL must penalise")
	}
	if r.strike("example.com", linkA) {
		t.Fatal("the count restarts after a penalty")
	}
	clk.Add(r.tune.strikeTTL)
	if r.strike("example.com", linkA) {
		t.Fatal("a strike older than strikeTTL must be forgotten")
	}
}
