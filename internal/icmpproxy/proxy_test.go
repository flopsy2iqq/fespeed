package icmpproxy

import (
	"bytes"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
)

var srcAddr = netip.MustParseAddr("192.168.1.5") // the chosen source's IPv4

type echoCall struct {
	src, dst netip.Addr
	ttl      uint8
	payload  []byte
	timeout  time.Duration
}

// harness wires a Proxy to fakes and tracks its worker goroutines.
type harness struct {
	t  *testing.T
	p  *Proxy
	wg sync.WaitGroup

	mu       sync.Mutex
	written  [][]byte
	calls    []echoCall
	srcAsked []netip.Addr
	released int

	sourceOK bool
	result   echoResult
	sendErr  error
	gate     chan struct{} // when non-nil, send blocks until it is closed
	started  chan struct{} // receives one value per send call
	writeErr error
}

func newHarness(t *testing.T) *harness {
	h := &harness{t: t, sourceOK: true, started: make(chan struct{}, 256)}
	h.p = newProxy(h.write, h.source, h.send, h.release, nil)
	h.p.spawn = func(f func()) {
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			f()
		}()
	}
	return h
}

func (h *harness) write(pkt []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.written = append(h.written, append([]byte(nil), pkt...))
	return h.writeErr
}

func (h *harness) source(dst netip.Addr) (netip.Addr, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.srcAsked = append(h.srcAsked, dst)
	return srcAddr, h.sourceOK
}

func (h *harness) send(src, dst netip.Addr, ttl uint8, payload []byte, timeout time.Duration) (echoResult, error) {
	h.mu.Lock()
	h.calls = append(h.calls, echoCall{src, dst, ttl, append([]byte(nil), payload...), timeout})
	gate, res, err := h.gate, h.result, h.sendErr
	h.mu.Unlock()
	h.started <- struct{}{}
	if gate != nil {
		<-gate
	}
	return res, err
}

func (h *harness) release() {
	h.mu.Lock()
	h.released++
	h.mu.Unlock()
}

func (h *harness) wait() {
	h.t.Helper()
	done := make(chan struct{})
	go func() { h.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		h.t.Fatal("workers did not finish")
	}
}

func (h *harness) snapshot() (written [][]byte, calls []echoCall, released int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.written, h.calls, h.released
}

func request(ttl uint8) []byte {
	return echoRequest(appAddr, farAddr, ttl, 0x0100, 5, testData, nil)
}

func TestProxyEchoSuccess(t *testing.T) {
	h := newHarness(t)
	h.result = echoResult{status: ipSuccess, from: farAddr, ttl: 117}
	h.p.Handle(request(128))
	h.wait()

	written, calls, _ := h.snapshot()
	if len(calls) != 1 {
		t.Fatalf("send calls = %d, want 1", len(calls))
	}
	c := calls[0]
	if c.src != srcAddr || c.dst != farAddr || c.ttl != 128 || c.timeout != 2*time.Second || !bytes.Equal(c.payload, testData) {
		t.Fatalf("send(%v, %v, %d, %q, %v)", c.src, c.dst, c.ttl, c.payload, c.timeout)
	}
	if len(h.srcAsked) != 1 || h.srcAsked[0] != farAddr {
		t.Fatalf("source asked for %v", h.srcAsked)
	}
	if len(written) != 1 {
		t.Fatalf("written %d packets, want 1", len(written))
	}
	icmp := checkIPv4(t, written[0], farAddr, appAddr)
	if icmp.Type() != header.ICMPv4EchoReply || icmp.Ident() != 0x0100 || icmp.Sequence() != 5 || !bytes.Equal(icmp.Payload(), testData) {
		t.Fatalf("bad reply type %d id %#x seq %d", icmp.Type(), icmp.Ident(), icmp.Sequence())
	}
	if ttl := header.IPv4(written[0]).TTL(); ttl != 117 {
		t.Fatalf("reply TTL %d, want the remote's 117", ttl)
	}
}

func TestProxyEchoSuccessWithoutReplyTTL(t *testing.T) {
	h := newHarness(t)
	h.result = echoResult{status: ipSuccess, from: farAddr}
	h.p.Handle(request(64))
	h.wait()
	written, _, _ := h.snapshot()
	if len(written) != 1 || header.IPv4(written[0]).TTL() == 0 {
		t.Fatalf("written %d packets", len(written))
	}
}

func TestProxyTTLExpired(t *testing.T) {
	h := newHarness(t)
	h.result = echoResult{status: ipTTLExpiredTransit, from: hopAddr, ttl: 254}
	req := request(1)
	h.p.Handle(req)
	h.wait()

	written, calls, _ := h.snapshot()
	if len(calls) != 1 || calls[0].ttl != 1 {
		t.Fatalf("calls %+v", calls)
	}
	if len(written) != 1 {
		t.Fatalf("written %d packets, want 1", len(written))
	}
	icmp := checkIPv4(t, written[0], hopAddr, appAddr)
	if icmp.Type() != header.ICMPv4TimeExceeded || !bytes.Equal(icmp[8:], req[:28]) {
		t.Fatalf("bad time exceeded: type %d", icmp.Type())
	}
}

func TestProxyTTLExpiredWithoutHopWritesNothing(t *testing.T) {
	h := newHarness(t)
	h.result = echoResult{status: ipTTLExpiredTransit}
	h.p.Handle(request(1))
	h.wait()
	if written, _, _ := h.snapshot(); len(written) != 0 {
		t.Fatalf("written %d packets, want 0", len(written))
	}
}

func TestProxyOtherOutcomesWriteNothing(t *testing.T) {
	cases := map[string]func(h *harness){
		"timeout":          func(h *harness) { h.result = echoResult{status: ipReqTimedOut} },
		"host unreachable": func(h *harness) { h.result = echoResult{status: 11003, from: hopAddr} },
		"send error":       func(h *harness) { h.sendErr = errors.New("boom") },
	}
	for name, set := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			set(h)
			h.p.Handle(request(64))
			h.wait()
			written, calls, _ := h.snapshot()
			if len(calls) != 1 || len(written) != 0 {
				t.Fatalf("calls %d, written %d; want 1, 0", len(calls), len(written))
			}
		})
	}
}

func TestProxyNoSourceSendsNothing(t *testing.T) {
	h := newHarness(t)
	h.sourceOK = false
	h.p.Handle(request(64))
	h.wait()
	written, calls, _ := h.snapshot()
	if len(calls) != 0 || len(written) != 0 {
		t.Fatalf("calls %d, written %d; want 0, 0", len(calls), len(written))
	}
}

func TestProxyIgnoresMalformed(t *testing.T) {
	h := newHarness(t)
	bad := request(64)
	bad[len(bad)-1] ^= 0xff // breaks the ICMP checksum
	h.p.Handle(bad)
	h.p.Handle(nil)
	h.wait()
	if _, calls, _ := h.snapshot(); len(calls) != 0 {
		t.Fatalf("send calls = %d, want 0", len(calls))
	}
}

func TestProxyCopiesPacket(t *testing.T) {
	h := newHarness(t)
	h.gate = make(chan struct{})
	h.result = echoResult{status: ipSuccess, from: farAddr}
	pkt := request(64)
	h.p.Handle(pkt) // must return while send is blocked
	<-h.started
	for i := range pkt {
		pkt[i] = 0 // the caller reuses its buffer
	}
	close(h.gate)
	h.wait()
	written, _, _ := h.snapshot()
	if len(written) != 1 {
		t.Fatalf("written %d packets", len(written))
	}
	checkIPv4(t, written[0], farAddr, appAddr)
}

func TestProxyLimitsInFlight(t *testing.T) {
	h := newHarness(t)
	h.gate = make(chan struct{})
	h.result = echoResult{status: ipReqTimedOut}
	for i := 0; i < maxInFlight+6; i++ {
		h.p.Handle(request(64))
	}
	for i := 0; i < maxInFlight; i++ {
		select {
		case <-h.started:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d workers started", i)
		}
	}
	close(h.gate)
	h.wait()
	if _, calls, _ := h.snapshot(); len(calls) != maxInFlight {
		t.Fatalf("send calls = %d, want %d", len(calls), maxInFlight)
	}

	// Finished workers free their slots.
	h.p.Handle(request(64))
	h.wait()
	if _, calls, _ := h.snapshot(); len(calls) != maxInFlight+1 {
		t.Fatalf("send calls = %d after slots freed, want %d", len(calls), maxInFlight+1)
	}
}

func TestProxyCloseSuppressesLateReplies(t *testing.T) {
	h := newHarness(t)
	h.gate = make(chan struct{})
	h.result = echoResult{status: ipSuccess, from: farAddr}
	h.p.Handle(request(64))
	<-h.started

	h.p.Close() // must not wait for the blocked worker
	if _, _, released := h.snapshot(); released != 0 {
		t.Fatal("handle released while a worker still uses it")
	}
	h.p.Handle(request(64)) // ignored after Close
	close(h.gate)
	h.wait()

	written, calls, released := h.snapshot()
	if len(written) != 0 {
		t.Fatalf("written %d packets after Close", len(written))
	}
	if len(calls) != 1 {
		t.Fatalf("send calls = %d, want 1", len(calls))
	}
	if released != 1 {
		t.Fatalf("released %d times, want 1", released)
	}
}

// A worker that only gets to run after Close must not ask the engine for a
// source (it may be torn down) nor send a ping through the network.
func TestProxyWorkerStartingAfterCloseDoesNothing(t *testing.T) {
	h := newHarness(t)
	h.result = echoResult{status: ipSuccess, from: farAddr}
	var pending []func()
	h.p.spawn = func(f func()) { pending = append(pending, f) } // not scheduled yet
	h.p.Handle(request(64))
	h.p.Close()
	if _, _, released := h.snapshot(); released != 0 {
		t.Fatal("handle released while a worker is pending")
	}
	for _, f := range pending {
		f()
	}

	written, calls, released := h.snapshot()
	h.mu.Lock()
	asked := len(h.srcAsked)
	h.mu.Unlock()
	if asked != 0 || len(calls) != 0 || len(written) != 0 {
		t.Fatalf("after Close: source asked %d, send calls %d, written %d; want 0, 0, 0", asked, len(calls), len(written))
	}
	if released != 1 {
		t.Fatalf("released %d times, want 1", released)
	}
}

func TestProxyCloseIdleReleasesOnce(t *testing.T) {
	h := newHarness(t)
	h.p.Close()
	h.p.Close()
	if _, _, released := h.snapshot(); released != 1 {
		t.Fatalf("released %d times, want 1", released)
	}
}

func TestProxyWriteErrorIsHarmless(t *testing.T) {
	h := newHarness(t)
	h.writeErr = errors.New("device closed")
	h.result = echoResult{status: ipSuccess, from: farAddr}
	h.p.Handle(request(64))
	h.wait()
	if written, _, _ := h.snapshot(); len(written) != 1 {
		t.Fatalf("written %d packets", len(written))
	}
}

func TestProxyConcurrentHandle(t *testing.T) {
	h := newHarness(t)
	h.result = echoResult{status: ipSuccess, from: farAddr}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				h.p.Handle(request(64))
			}
		}()
	}
	wg.Wait()
	h.wait()
	written, calls, _ := h.snapshot()
	if len(calls) == 0 || len(written) != len(calls) {
		t.Fatalf("calls %d, written %d", len(calls), len(written))
	}
}
