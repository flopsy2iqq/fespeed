package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

var (
	ru1 = netip.MustParseAddrPort("192.0.2.1:443")
	ru2 = netip.MustParseAddrPort("192.0.2.2:443")
	fo1 = netip.MustParseAddrPort("198.51.100.1:443")
	fo2 = netip.MustParseAddrPort("198.51.100.2:443")
	fo3 = netip.MustParseAddrPort("198.51.100.3:443")

	testLink = dialer.Link{ID: "{11111111-2222-3333-4444-555555555555}", IPv4: netip.MustParseAddr("10.1.1.2"), IfIndex: 12}
)

type dialRec struct {
	link     dialer.Link
	dst      netip.AddrPort
	at       time.Time
	deadline time.Duration // ctx deadline relative to the call, 0 if none
}

type fakeNet struct {
	mu    sync.Mutex
	calls []dialRec
	// answer decides what a dial to dst does; nil means fail at once.
	answer func(ctx context.Context, dst netip.AddrPort) (net.Conn, error)
}

func (f *fakeNet) dial(ctx context.Context, l dialer.Link, dst netip.AddrPort) (net.Conn, error) {
	now := time.Now()
	var dl time.Duration
	if d, ok := ctx.Deadline(); ok {
		dl = d.Sub(now)
	}
	f.mu.Lock()
	f.calls = append(f.calls, dialRec{link: l, dst: dst, at: now, deadline: dl})
	answer := f.answer
	f.mu.Unlock()
	if answer == nil {
		return nil, errors.New("unreachable")
	}
	return answer(ctx, dst)
}

func (f *fakeNet) get() []dialRec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]dialRec(nil), f.calls...)
}

func installFake(t *testing.T, f *fakeNet) {
	t.Helper()
	old := dialTCP
	dialTCP = f.dial
	t.Cleanup(func() { dialTCP = old })
}

// pipeConn returns one end of an in-memory connection, standing in for a
// completed handshake.
func pipeConn() net.Conn {
	a, b := net.Pipe()
	b.Close()
	return a
}

// answerSet answers instantly for the listed targets and fails the rest.
func answerSet(ok ...netip.AddrPort) func(context.Context, netip.AddrPort) (net.Conn, error) {
	set := map[netip.AddrPort]bool{}
	for _, a := range ok {
		set[a] = true
	}
	return func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		if set[dst] {
			return pipeConn(), nil
		}
		return nil, errors.New("no route")
	}
}

func blockForever(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// newTestProber returns a prober with fake targets and fast timers; HTTPS
// checks are pushed far out unless a test enables them.
func newTestProber(onRound func(Round), onHTTPS func(HTTPSResult)) *Prober {
	p := New(testLink, onRound, onHTTPS, nil)
	p.ru = []netip.AddrPort{ru1, ru2}
	p.foreign = []netip.AddrPort{fo1, fo2, fo3}
	p.roundEvery = 30 * time.Millisecond
	p.roundTimeout = 200 * time.Millisecond
	p.burstTimeout = 200 * time.Millisecond
	p.httpsEvery = time.Hour
	p.httpsChecks = nil
	return p
}

// collectRounds runs p until n rounds were delivered or the wait expires.
func collectRounds(t *testing.T, p *Prober, rounds *roundSink, n int, wait time.Duration) []Round {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		p.Run(ctx)
		close(done)
	}()
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) && len(rounds.get()) < n {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	got := rounds.get()
	if len(got) < n {
		t.Fatalf("got %d rounds, want at least %d", len(got), n)
	}
	return got
}

type roundSink struct {
	mu      sync.Mutex
	rounds  []Round
	inCall  atomic.Int32
	overlap atomic.Bool
}

func (s *roundSink) add(r Round) {
	if s.inCall.Add(1) > 1 {
		s.overlap.Store(true)
	}
	time.Sleep(time.Millisecond)
	s.mu.Lock()
	s.rounds = append(s.rounds, r)
	s.mu.Unlock()
	s.inCall.Add(-1)
}

func (s *roundSink) get() []Round {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Round(nil), s.rounds...)
}

func TestDefaults(t *testing.T) {
	wantRU := []netip.AddrPort{
		netip.MustParseAddrPort("77.88.8.8:443"),
		netip.MustParseAddrPort("87.250.250.242:443"),
	}
	wantForeign := []netip.AddrPort{
		netip.MustParseAddrPort("1.1.1.1:443"),
		netip.MustParseAddrPort("8.8.8.8:443"),
		netip.MustParseAddrPort("9.9.9.9:443"),
	}
	if !equalAddrs(DefaultRU, wantRU) {
		t.Errorf("DefaultRU = %v", DefaultRU)
	}
	if !equalAddrs(DefaultForeign, wantForeign) {
		t.Errorf("DefaultForeign = %v", DefaultForeign)
	}
	p := New(testLink, nil, nil, nil)
	if p.roundEvery != time.Second || p.roundTimeout != 3*time.Second ||
		p.burstTimeout != 3*time.Second || p.httpsEvery != 10*time.Second {
		t.Errorf("timers = %v %v %v %v", p.roundEvery, p.roundTimeout, p.burstTimeout, p.httpsEvery)
	}
	if !equalAddrs(p.ru, wantRU) || !equalAddrs(p.foreign, wantForeign) {
		t.Errorf("prober targets = %v %v", p.ru, p.foreign)
	}
}

func equalAddrs(a, b []netip.AddrPort) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestRoundOutcomes(t *testing.T) {
	tests := []struct {
		name      string
		ok        []netip.AddrPort
		want      model.RoundOutcome
		ruAnswer  bool
		forAnswer bool
	}{
		{"both", []netip.AddrPort{ru1, fo1}, model.RoundBoth, true, true},
		{"ru only", []netip.AddrPort{ru1}, model.RoundRUOnly, true, false},
		{"foreign only", []netip.AddrPort{fo1}, model.RoundForeignOnly, false, true},
		{"none", nil, model.RoundNone, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			installFake(t, &fakeNet{answer: answerSet(tt.ok...)})
			sink := &roundSink{}
			p := newTestProber(sink.add, nil)
			start := time.Now()
			r := collectRounds(t, p, sink, 1, 3*time.Second)[0]
			if r.Outcome != tt.want {
				t.Errorf("Outcome = %v, want %v", r.Outcome, tt.want)
			}
			if r.Link != testLink.ID {
				t.Errorf("Link = %s", r.Link)
			}
			if r.At.Before(start.Add(-time.Second)) || r.At.After(time.Now()) {
				t.Errorf("At = %v, start %v", r.At, start)
			}
			if got := r.RURTT >= 0; got != tt.ruAnswer || (!got && r.RURTT != -1) {
				t.Errorf("RURTT = %v, answered want %v", r.RURTT, tt.ruAnswer)
			}
			if got := r.ForeignRTT >= 0; got != tt.forAnswer || (!got && r.ForeignRTT != -1) {
				t.Errorf("ForeignRTT = %v, answered want %v", r.ForeignRTT, tt.forAnswer)
			}
		})
	}
}

func TestRoundRTTMeasured(t *testing.T) {
	installFake(t, &fakeNet{answer: func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		time.Sleep(80 * time.Millisecond)
		return pipeConn(), nil
	}})
	sink := &roundSink{}
	p := newTestProber(sink.add, nil)
	r := collectRounds(t, p, sink, 1, 3*time.Second)[0]
	for name, rtt := range map[string]time.Duration{"ru": r.RURTT, "foreign": r.ForeignRTT} {
		if rtt < 60*time.Millisecond || rtt > 190*time.Millisecond {
			t.Errorf("%s RTT = %v, want about 80ms", name, rtt)
		}
	}
}

func TestRoundTimeoutIsThreeSeconds(t *testing.T) {
	f := &fakeNet{answer: answerSet(ru1, fo1)}
	installFake(t, f)
	sink := &roundSink{}
	p := New(testLink, sink.add, nil, nil)
	p.ru = []netip.AddrPort{ru1}
	p.foreign = []netip.AddrPort{fo1}
	p.roundEvery = 30 * time.Millisecond
	p.httpsEvery = time.Hour
	p.httpsChecks = nil
	collectRounds(t, p, sink, 1, 3*time.Second)
	calls := f.get()
	if len(calls) < 2 {
		t.Fatalf("dials = %d", len(calls))
	}
	for _, c := range calls[:2] {
		if c.deadline < 2900*time.Millisecond || c.deadline > 3*time.Second {
			t.Errorf("dial to %v had deadline %v, want 3s", c.dst, c.deadline)
		}
		if c.link != testLink {
			t.Errorf("dial through %+v, want %+v", c.link, testLink)
		}
	}
}

func TestRoundTimeoutRespected(t *testing.T) {
	installFake(t, &fakeNet{answer: func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		if dst == ru1 || dst == ru2 {
			return pipeConn(), nil
		}
		return blockForever(ctx, dst)
	}})
	sink := &roundSink{}
	p := newTestProber(sink.add, nil)
	p.roundEvery = time.Hour // a single round
	start := time.Now()
	r := collectRounds(t, p, sink, 1, 3*time.Second)[0]
	elapsed := time.Since(start)
	if r.Outcome != model.RoundRUOnly || r.ForeignRTT != -1 {
		t.Errorf("round = %+v, want RU only with foreign -1", r)
	}
	if elapsed < 180*time.Millisecond || elapsed > time.Second {
		t.Errorf("round delivered after %v, want after the 200ms timeout", elapsed)
	}
}

func TestLateAnswerIsNoAnswer(t *testing.T) {
	installFake(t, &fakeNet{answer: func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		time.Sleep(260 * time.Millisecond) // ignores ctx, answers after the 200ms timeout
		return pipeConn(), nil
	}})
	sink := &roundSink{}
	p := newTestProber(sink.add, nil)
	p.roundEvery = time.Hour
	r := collectRounds(t, p, sink, 1, 3*time.Second)[0]
	if r.Outcome != model.RoundNone || r.RURTT != -1 || r.ForeignRTT != -1 {
		t.Errorf("round = %+v, want none", r)
	}
}

// lingerConn records how a probe connection is closed.
type lingerConn struct {
	net.Conn
	mu       sync.Mutex
	linger   int  // value passed to SetLinger; -2 when never called
	closed   bool // Close was called
	lingered bool // SetLinger was called before Close
}

func (c *lingerConn) SetLinger(sec int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.linger = sec
	c.lingered = !c.closed
	return nil
}

func (c *lingerConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return c.Conn.Close()
}

func TestProbeClosesWithReset(t *testing.T) {
	var mu sync.Mutex
	var conns []*lingerConn
	installFake(t, &fakeNet{answer: func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		c := &lingerConn{Conn: pipeConn(), linger: -2}
		mu.Lock()
		conns = append(conns, c)
		mu.Unlock()
		return c, nil
	}})
	sink := &roundSink{}
	p := newTestProber(sink.add, nil)
	p.roundEvery = time.Hour
	collectRounds(t, p, sink, 1, 3*time.Second)
	if got := p.Burst(context.Background(), 1, 0); got[0] != model.RoundBoth {
		t.Fatalf("Burst = %v", got)
	}
	if !check(context.Background(), testLink, []netip.AddrPort{ru1}, time.Second) {
		t.Fatal("check = false")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(conns) != 5 {
		t.Fatalf("probe connections = %d, want 5", len(conns))
	}
	for i, c := range conns {
		c.mu.Lock()
		// Linger 0 makes Close send RST, so a probe leaves no TIME_WAIT
		// socket holding a local port for minutes.
		if !c.closed || !c.lingered || c.linger != 0 {
			t.Errorf("conn %d: closed=%v, SetLinger before Close=%v, linger=%d; want SetLinger(0) then Close",
				i, c.closed, c.lingered, c.linger)
		}
		c.mu.Unlock()
	}
}

func TestTargetRotation(t *testing.T) {
	p := New(testLink, nil, nil, nil)
	p.ru = []netip.AddrPort{ru1, ru2}
	p.foreign = []netip.AddrPort{fo1, fo2, fo3}
	wantRU := []netip.AddrPort{ru1, ru2, ru1, ru2, ru1, ru2}
	wantFo := []netip.AddrPort{fo1, fo2, fo3, fo1, fo2, fo3}
	for i := range 6 {
		ru, fo := p.nextTargets()
		if ru != wantRU[i] || fo != wantFo[i] {
			t.Fatalf("round %d targets = %v %v, want %v %v", i, ru, fo, wantRU[i], wantFo[i])
		}
	}
}

func TestRunRotatesTargets(t *testing.T) {
	f := &fakeNet{answer: answerSet(ru1, ru2, fo1, fo2, fo3)}
	installFake(t, f)
	sink := &roundSink{}
	p := newTestProber(sink.add, nil)
	p.roundEvery = 40 * time.Millisecond
	collectRounds(t, p, sink, 6, 5*time.Second)
	var ru, fo []netip.AddrPort
	for _, c := range f.get() {
		switch c.dst {
		case ru1, ru2:
			ru = append(ru, c.dst)
		default:
			fo = append(fo, c.dst)
		}
	}
	if len(ru) < 6 || len(fo) < 6 {
		t.Fatalf("dials ru=%v fo=%v", ru, fo)
	}
	if !equalAddrs(ru[:4], []netip.AddrPort{ru1, ru2, ru1, ru2}) {
		t.Errorf("RU targets = %v", ru[:4])
	}
	if !equalAddrs(fo[:6], []netip.AddrPort{fo1, fo2, fo3, fo1, fo2, fo3}) {
		t.Errorf("foreign targets = %v", fo[:6])
	}
}

func TestRoundsDeliveredInStartOrderWithoutOverlap(t *testing.T) {
	var first atomic.Bool
	installFake(t, &fakeNet{answer: func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		// The first foreign probe is slow, later rounds finish before it.
		if (dst == fo1) && first.CompareAndSwap(false, true) {
			time.Sleep(150 * time.Millisecond)
		}
		return pipeConn(), nil
	}})
	sink := &roundSink{}
	p := newTestProber(sink.add, nil)
	p.roundEvery = 20 * time.Millisecond
	rounds := collectRounds(t, p, sink, 8, 5*time.Second)
	for i := 1; i < len(rounds); i++ {
		if rounds[i].At.Before(rounds[i-1].At) {
			t.Fatalf("delivered round %d started at %v, before delivered round %d (started %v)", i, rounds[i].At, i-1, rounds[i-1].At)
		}
	}
	if sink.overlap.Load() {
		t.Error("onRound was called concurrently")
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	installFake(t, &fakeNet{answer: blockForever})
	var calls atomic.Int32
	p := newTestProber(func(Round) { calls.Add(1) }, func(HTTPSResult) { calls.Add(1) })
	p.roundTimeout = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		p.Run(ctx)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
	n := calls.Load()
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != n || n != 0 {
		t.Errorf("callbacks after cancel: %d", calls.Load())
	}
}

func TestSetLink(t *testing.T) {
	f := &fakeNet{answer: answerSet(ru1, ru2, fo1, fo2, fo3)}
	installFake(t, f)
	sink := &roundSink{}
	p := newTestProber(sink.add, nil)
	other := dialer.Link{ID: "{99999999-2222-3333-4444-555555555555}", IPv4: netip.MustParseAddr("10.2.2.2"), IfIndex: 33}
	p.SetLink(other)
	r := collectRounds(t, p, sink, 1, 3*time.Second)[0]
	if r.Link != other.ID {
		t.Errorf("Round.Link = %s, want %s", r.Link, other.ID)
	}
	for _, c := range f.get() {
		if c.link != other {
			t.Fatalf("dial through %+v, want %+v", c.link, other)
		}
	}
}

func TestBurst(t *testing.T) {
	// Probe i uses ru[i%2] and foreign[i%3].
	f := &fakeNet{answer: answerSet(ru1, fo2, fo3)}
	installFake(t, f)
	var rounds atomic.Int32
	p := newTestProber(func(Round) { rounds.Add(1) }, nil)
	// The default: a suspicion burst on a saturated link must outlast 1-2 s
	// of queueing delay, like a round.
	p.burstTimeout = defaultBurstTimeout
	start := time.Now()
	got := p.Burst(context.Background(), 3, 60*time.Millisecond)
	elapsed := time.Since(start)
	want := []model.RoundOutcome{model.RoundRUOnly, model.RoundForeignOnly, model.RoundBoth}
	if len(got) != 3 {
		t.Fatalf("Burst returned %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("outcome %d = %v, want %v", i, got[i], want[i])
		}
	}
	if elapsed < 110*time.Millisecond || elapsed > time.Second {
		t.Errorf("Burst took %v, want about 2 gaps", elapsed)
	}
	calls := f.get()
	if len(calls) != 6 {
		t.Fatalf("dials = %d, want 6", len(calls))
	}
	var starts []time.Time
	for _, c := range calls {
		if c.deadline < 2900*time.Millisecond || c.deadline > 3*time.Second {
			t.Errorf("burst dial deadline %v, want 3s", c.deadline)
		}
		if c.dst == fo1 || c.dst == fo2 || c.dst == fo3 {
			starts = append(starts, c.at)
		}
	}
	for i := 1; i < len(starts); i++ {
		if gap := starts[i].Sub(starts[i-1]); gap < 50*time.Millisecond {
			t.Errorf("probe %d started %v after the previous one, want >= 60ms", i, gap)
		}
	}
	if rounds.Load() != 0 {
		t.Error("burst probes were delivered as rounds")
	}
}

func TestBurstWaitsForSlowProbes(t *testing.T) {
	installFake(t, &fakeNet{answer: blockForever})
	p := newTestProber(nil, nil)
	start := time.Now()
	got := p.Burst(context.Background(), 2, 10*time.Millisecond)
	elapsed := time.Since(start)
	if len(got) != 2 || got[0] != model.RoundNone || got[1] != model.RoundNone {
		t.Errorf("Burst = %v", got)
	}
	if elapsed < 190*time.Millisecond || elapsed > time.Second {
		t.Errorf("Burst took %v, want the 200ms probe timeout", elapsed)
	}
}

func TestBurstEdgeCases(t *testing.T) {
	installFake(t, &fakeNet{answer: answerSet(ru1, fo1)})
	p := newTestProber(nil, nil)
	if got := p.Burst(context.Background(), 0, time.Millisecond); len(got) != 0 {
		t.Errorf("Burst(0) = %v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	got := p.Burst(ctx, 3, time.Second)
	if time.Since(start) > 500*time.Millisecond {
		t.Errorf("canceled Burst took %v", time.Since(start))
	}
	if len(got) != 3 {
		t.Fatalf("Burst = %v, want 3 outcomes", got)
	}
	for i, o := range got {
		if o != model.RoundNone {
			t.Errorf("outcome %d = %v, want none after cancel", i, o)
		}
	}
}

func TestCheck(t *testing.T) {
	all := append(append([]netip.AddrPort(nil), DefaultRU...), DefaultForeign...)
	t.Run("one target answers", func(t *testing.T) {
		f := &fakeNet{}
		f.answer = func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
			if dst != DefaultForeign[1] {
				return blockForever(ctx, dst)
			}
			// Answer once every target was dialed, so the test can see
			// that Check probes them all at the same time.
			for wait := time.Now().Add(time.Second); len(f.get()) < len(all) && time.Now().Before(wait); {
				time.Sleep(time.Millisecond)
			}
			return pipeConn(), nil
		}
		installFake(t, f)
		start := time.Now()
		if !Check(context.Background(), testLink) {
			t.Fatal("Check = false")
		}
		if d := time.Since(start); d > 500*time.Millisecond {
			t.Errorf("Check took %v; it must return at the first answer", d)
		}
		seen := map[netip.AddrPort]bool{}
		for _, c := range f.get() {
			seen[c.dst] = true
			if c.link != testLink {
				t.Errorf("dial through %+v", c.link)
			}
			if c.deadline < 1900*time.Millisecond || c.deadline > 2*time.Second {
				t.Errorf("Check dial deadline %v, want 2s", c.deadline)
			}
		}
		for _, a := range all {
			if !seen[a] {
				t.Errorf("Check did not try %v", a)
			}
		}
	})
	t.Run("nothing answers", func(t *testing.T) {
		installFake(t, &fakeNet{})
		if Check(context.Background(), testLink) {
			t.Fatal("Check = true")
		}
	})
	t.Run("timeout", func(t *testing.T) {
		installFake(t, &fakeNet{answer: blockForever})
		start := time.Now()
		if check(context.Background(), testLink, all, 100*time.Millisecond) {
			t.Fatal("check = true")
		}
		if d := time.Since(start); d < 90*time.Millisecond || d > time.Second {
			t.Errorf("check took %v, want its 100ms timeout", d)
		}
	})
}
