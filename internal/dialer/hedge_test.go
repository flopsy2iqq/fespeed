package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

var hedgeDst = netip.MustParseAddrPort("203.0.113.10:443")

const (
	linkA model.LinkID = "{AAAAAAAA-0000-0000-0000-000000000001}"
	linkB model.LinkID = "{BBBBBBBB-0000-0000-0000-000000000002}"
	linkC model.LinkID = "{CCCCCCCC-0000-0000-0000-000000000003}"
)

func lnk(id model.LinkID) Link {
	return Link{ID: id, IPv4: netip.MustParseAddr("192.0.2.1"), IfIndex: 7}
}

// connFactory hands out real loopback TCP connections so stubs can succeed
// with a *net.TCPConn whose Close can be observed.
type connFactory struct {
	t  *testing.T
	ln net.Listener
}

func newConnFactory(t *testing.T) *connFactory {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var mu sync.Mutex
	var accepted []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			accepted = append(accepted, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range accepted {
			c.Close()
		}
		mu.Unlock()
	})
	return &connFactory{t: t, ln: ln}
}

func (f *connFactory) conn() *net.TCPConn {
	c, err := net.Dial("tcp4", f.ln.Addr().String())
	if err != nil {
		f.t.Errorf("dial factory: %v", err)
		return nil
	}
	tc := c.(*net.TCPConn)
	f.t.Cleanup(func() { tc.Close() })
	return tc
}

type dialCall struct {
	id model.LinkID
	at time.Duration // since the stub was installed
}

type dialLog struct {
	mu    sync.Mutex
	start time.Time
	calls []dialCall
}

func (d *dialLog) record(id model.LinkID) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, dialCall{id: id, at: time.Since(d.start)})
}

func (d *dialLog) get() []dialCall {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]dialCall(nil), d.calls...)
}

func (d *dialLog) find(id model.LinkID) (dialCall, bool) {
	for _, c := range d.get() {
		if c.id == id {
			return c, true
		}
	}
	return dialCall{}, false
}

type behavior func(ctx context.Context) (*net.TCPConn, error)

// stubDial replaces the per-attempt dial function for the duration of the test.
func stubDial(t *testing.T, script map[model.LinkID]behavior) *dialLog {
	t.Helper()
	log := &dialLog{start: time.Now()}
	old := dialAttempt
	dialAttempt = func(ctx context.Context, l Link, dst netip.AddrPort) (*net.TCPConn, error) {
		log.record(l.ID)
		if dst != hedgeDst {
			t.Errorf("dial dst = %v, want %v", dst, hedgeDst)
		}
		b, ok := script[l.ID]
		if !ok {
			t.Errorf("unexpected dial through %s", l.ID)
			return nil, errors.New("unexpected link")
		}
		return b(ctx)
	}
	t.Cleanup(func() { dialAttempt = old })
	return log
}

func succeedAfter(f *connFactory, d time.Duration) behavior {
	return func(ctx context.Context) (*net.TCPConn, error) {
		select {
		case <-time.After(d):
			return f.conn(), nil
		case <-ctx.Done():
			return nil, &net.OpError{Op: "dial", Err: ctx.Err()}
		}
	}
}

// succeedIgnoringCtx connects after d even when the context was canceled,
// like a connect that completes just as the caller gives up.
func succeedIgnoringCtx(f *connFactory, d time.Duration, out chan<- *net.TCPConn) behavior {
	return func(ctx context.Context) (*net.TCPConn, error) {
		time.Sleep(d)
		c := f.conn()
		out <- c
		return c, nil
	}
}

func failAfter(d time.Duration, err error) behavior {
	return func(ctx context.Context) (*net.TCPConn, error) {
		select {
		case <-time.After(d):
			return nil, err
		case <-ctx.Done():
			return nil, &net.OpError{Op: "dial", Err: ctx.Err()}
		}
	}
}

func blockUntilDone(canceled chan<- struct{}) behavior {
	return func(ctx context.Context) (*net.TCPConn, error) {
		<-ctx.Done()
		if canceled != nil {
			close(canceled)
		}
		return nil, &net.OpError{Op: "dial", Err: ctx.Err()}
	}
}

func errnoErr(n syscall.Errno) error {
	return &net.OpError{Op: "dial", Net: "tcp4", Err: os.NewSyscallError("connectex", n)}
}

var (
	errRefused     = errnoErr(syscall.ECONNREFUSED)
	errUnreachable = errnoErr(syscall.ENETUNREACH)
	errTimedOut    = errnoErr(syscall.ETIMEDOUT)
)

func TestDialHedgedPrimaryWinsWithoutHedge(t *testing.T) {
	f := newConnFactory(t)
	log := stubDial(t, map[model.LinkID]behavior{
		linkA: succeedAfter(f, 20*time.Millisecond),
		linkB: succeedAfter(f, 0),
	})
	res, err := DialHedged(context.Background(), hedgeDst,
		[]Attempt{{Link: lnk(linkA)}, {Link: lnk(linkB), After: 300 * time.Millisecond}}, 10*time.Second)
	if err != nil {
		t.Fatalf("DialHedged: %v", err)
	}
	if res.Link != linkA || res.Conn == nil {
		t.Fatalf("winner = %s conn=%v, want %s", res.Link, res.Conn, linkA)
	}
	if res.ConnectRTT < 15*time.Millisecond || res.ConnectRTT > 250*time.Millisecond {
		t.Errorf("ConnectRTT = %v, want about 20ms", res.ConnectRTT)
	}
	if len(res.Errors) != 0 {
		t.Errorf("Errors = %v, want none", res.Errors)
	}
	if len(res.Overtaken) != 0 {
		t.Errorf("Overtaken = %v, want none", res.Overtaken)
	}
	time.Sleep(400 * time.Millisecond)
	if _, ok := log.find(linkB); ok {
		t.Errorf("hedge attempt through B started after the primary won")
	}
}

func TestDialHedgedFirstAfterIgnored(t *testing.T) {
	f := newConnFactory(t)
	stubDial(t, map[model.LinkID]behavior{linkA: succeedAfter(f, 0)})
	start := time.Now()
	res, err := DialHedged(context.Background(), hedgeDst,
		[]Attempt{{Link: lnk(linkA), After: time.Hour}}, time.Second)
	if err != nil || res.Link != linkA {
		t.Fatalf("DialHedged = %v, %v", res.Link, err)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("first attempt waited %v; its After must be ignored", d)
	}
}

func TestDialHedgedStartsHedgeAtOffset(t *testing.T) {
	f := newConnFactory(t)
	canceled := make(chan struct{})
	log := stubDial(t, map[model.LinkID]behavior{
		linkA: blockUntilDone(canceled),
		linkB: succeedAfter(f, 10*time.Millisecond),
	})
	res, err := DialHedged(context.Background(), hedgeDst,
		[]Attempt{{Link: lnk(linkA)}, {Link: lnk(linkB), After: 100 * time.Millisecond}}, 10*time.Second)
	if err != nil {
		t.Fatalf("DialHedged: %v", err)
	}
	if res.Link != linkB {
		t.Fatalf("winner = %s, want %s", res.Link, linkB)
	}
	b, ok := log.find(linkB)
	if !ok || b.at < 90*time.Millisecond || b.at > 400*time.Millisecond {
		t.Errorf("hedge started at %v (found=%v), want about 100ms", b.at, ok)
	}
	if len(res.Errors) != 0 {
		t.Errorf("Errors = %v, want none (the loser was canceled, not failed)", res.Errors)
	}
	if len(res.Overtaken) != 1 || res.Overtaken[0] != linkA {
		t.Errorf("Overtaken = %v, want [%s]", res.Overtaken, linkA)
	}
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("losing attempt was not canceled")
	}
}

func TestDialHedgedRetryableFailureStartsNextAtOnce(t *testing.T) {
	f := newConnFactory(t)
	log := stubDial(t, map[model.LinkID]behavior{
		linkA: failAfter(10*time.Millisecond, errUnreachable),
		linkB: succeedAfter(f, 0),
	})
	start := time.Now()
	res, err := DialHedged(context.Background(), hedgeDst,
		[]Attempt{{Link: lnk(linkA)}, {Link: lnk(linkB), After: 5 * time.Second}}, 10*time.Second)
	if err != nil {
		t.Fatalf("DialHedged: %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v; next attempt must start at once after a retryable failure", d)
	}
	if res.Link != linkB {
		t.Fatalf("winner = %s, want %s", res.Link, linkB)
	}
	if len(res.Errors) != 1 || res.Errors[0].Link != linkA || res.Errors[0].Fail != FailUnreachable {
		t.Fatalf("Errors = %+v, want [A unreachable]", res.Errors)
	}
	if !errors.Is(res.Errors[0].Err, errUnreachable) {
		t.Errorf("Errors[0].Err = %v, want the dial error", res.Errors[0].Err)
	}
	if len(log.get()) != 2 {
		t.Errorf("dials = %v, want 2", log.get())
	}
}

func TestDialHedgedWaitsForOffsetWhileAnotherRuns(t *testing.T) {
	f := newConnFactory(t)
	log := stubDial(t, map[model.LinkID]behavior{
		linkA: failAfter(10*time.Millisecond, errTimedOut),
		linkB: blockUntilDone(nil),
		linkC: succeedAfter(f, 0),
	})
	res, err := DialHedged(context.Background(), hedgeDst, []Attempt{
		{Link: lnk(linkA)},
		{Link: lnk(linkB), After: 5 * time.Second},
		{Link: lnk(linkC), After: 150 * time.Millisecond},
	}, 10*time.Second)
	if err != nil {
		t.Fatalf("DialHedged: %v", err)
	}
	if res.Link != linkC {
		t.Fatalf("winner = %s, want %s", res.Link, linkC)
	}
	b, _ := log.find(linkB)
	c, _ := log.find(linkC)
	if b.at > 100*time.Millisecond {
		t.Errorf("B started at %v, want right after A failed", b.at)
	}
	if c.at < 140*time.Millisecond {
		t.Errorf("C started at %v, want at its 150ms offset while B is still running", c.at)
	}
}

func TestDialHedgedRefusedIsFinal(t *testing.T) {
	f := newConnFactory(t)
	log := stubDial(t, map[model.LinkID]behavior{
		linkA: failAfter(10*time.Millisecond, errRefused),
		linkB: succeedAfter(f, 0),
	})
	res, err := DialHedged(context.Background(), hedgeDst,
		[]Attempt{{Link: lnk(linkA)}, {Link: lnk(linkB), After: 50 * time.Millisecond}}, 10*time.Second)
	if err == nil {
		t.Fatalf("DialHedged succeeded through %s, want refused", res.Link)
	}
	if got := Classify(err); got != FailRefused {
		t.Errorf("Classify(err) = %v, want refused (err=%v)", got, err)
	}
	if res.Conn != nil {
		t.Errorf("Conn = %v, want nil", res.Conn)
	}
	if len(res.Errors) != 1 || res.Errors[0].Fail != FailRefused || res.Errors[0].Link != linkA {
		t.Errorf("Errors = %+v, want [A refused]", res.Errors)
	}
	time.Sleep(150 * time.Millisecond)
	if _, ok := log.find(linkB); ok {
		t.Error("a refused destination was retried through another link")
	}
}

func TestDialHedgedRefusedCancelsRunning(t *testing.T) {
	canceled := make(chan struct{})
	stubDial(t, map[model.LinkID]behavior{
		linkA: blockUntilDone(canceled),
		linkB: failAfter(0, errRefused),
	})
	res, err := DialHedged(context.Background(), hedgeDst,
		[]Attempt{{Link: lnk(linkA)}, {Link: lnk(linkB), After: 30 * time.Millisecond}}, 10*time.Second)
	if Classify(err) != FailRefused {
		t.Fatalf("err = %v, want refused", err)
	}
	if len(res.Errors) != 1 || res.Errors[0].Link != linkB {
		t.Errorf("Errors = %+v, want [B refused]", res.Errors)
	}
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("running attempt was not canceled after a refusal")
	}
}

func TestDialHedgedBudget(t *testing.T) {
	stubDial(t, map[model.LinkID]behavior{
		linkA: blockUntilDone(nil),
		linkB: blockUntilDone(nil),
	})
	start := time.Now()
	res, err := DialHedged(context.Background(), hedgeDst,
		[]Attempt{{Link: lnk(linkA)}, {Link: lnk(linkB), After: time.Hour}}, 120*time.Millisecond)
	d := time.Since(start)
	if err == nil {
		t.Fatal("DialHedged succeeded, want budget timeout")
	}
	if d < 100*time.Millisecond || d > time.Second {
		t.Errorf("returned after %v, want about 120ms", d)
	}
	if got := Classify(err); got != FailTimeout {
		t.Errorf("Classify(err) = %v, want timeout (err=%v)", got, err)
	}
	if len(res.Errors) != 1 || res.Errors[0].Link != linkA || res.Errors[0].Fail != FailTimeout {
		t.Errorf("Errors = %+v, want [A timeout]", res.Errors)
	}
}

func TestDialHedgedBudgetReturnsEvenIfDialIgnoresContext(t *testing.T) {
	f := newConnFactory(t)
	late := make(chan *net.TCPConn, 1)
	stubDial(t, map[model.LinkID]behavior{
		linkA: succeedIgnoringCtx(f, 300*time.Millisecond, late),
	})
	start := time.Now()
	_, err := DialHedged(context.Background(), hedgeDst, []Attempt{{Link: lnk(linkA)}}, 50*time.Millisecond)
	if Classify(err) != FailTimeout {
		t.Fatalf("err = %v, want timeout", err)
	}
	if d := time.Since(start); d > 250*time.Millisecond {
		t.Errorf("returned after %v; budget must bound the call", d)
	}
	waitClosed(t, <-late)
}

func TestDialHedgedWinnerClosesLoser(t *testing.T) {
	f := newConnFactory(t)
	late := make(chan *net.TCPConn, 1)
	stubDial(t, map[model.LinkID]behavior{
		linkA: succeedAfter(f, 60*time.Millisecond),
		linkB: succeedIgnoringCtx(f, 120*time.Millisecond, late),
	})
	res, err := DialHedged(context.Background(), hedgeDst,
		[]Attempt{{Link: lnk(linkA)}, {Link: lnk(linkB), After: 10 * time.Millisecond}}, 10*time.Second)
	if err != nil || res.Link != linkA {
		t.Fatalf("DialHedged = %s, %v; want A", res.Link, err)
	}
	var loser *net.TCPConn
	select {
	case loser = <-late:
	case <-time.After(2 * time.Second):
		t.Fatal("loser never connected")
	}
	waitClosed(t, loser)
	if _, err := res.Conn.Write([]byte("x")); err != nil {
		t.Errorf("winner conn unusable: %v", err)
	}
}

func waitClosed(t *testing.T, c *net.TCPConn) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := c.Write([]byte("x")); errors.Is(err, net.ErrClosed) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("losing connection was not closed")
}

func TestDialHedgedAllFail(t *testing.T) {
	stubDial(t, map[model.LinkID]behavior{
		linkA: failAfter(10*time.Millisecond, errTimedOut),
		linkB: failAfter(10*time.Millisecond, errUnreachable),
	})
	res, err := DialHedged(context.Background(), hedgeDst,
		[]Attempt{{Link: lnk(linkA)}, {Link: lnk(linkB), After: time.Hour}}, 10*time.Second)
	if err == nil {
		t.Fatal("DialHedged succeeded, want failure")
	}
	if len(res.Errors) != 2 || res.Errors[0].Link != linkA || res.Errors[1].Link != linkB {
		t.Fatalf("Errors = %+v, want [A, B]", res.Errors)
	}
	if res.Errors[0].Fail != FailTimeout || res.Errors[1].Fail != FailUnreachable {
		t.Errorf("Errors = %+v, want timeout then unreachable", res.Errors)
	}
	if got := Classify(err); got != FailUnreachable {
		t.Errorf("Classify(err) = %v, want the last failure (unreachable)", got)
	}
}

func TestDialHedgedParentCancel(t *testing.T) {
	stubDial(t, map[model.LinkID]behavior{linkA: blockUntilDone(nil)})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(30*time.Millisecond, cancel)
	start := time.Now()
	_, err := DialHedged(ctx, hedgeDst, []Attempt{{Link: lnk(linkA)}}, 10*time.Second)
	if got := Classify(err); got != FailCanceled {
		t.Errorf("Classify(err) = %v, want canceled (err=%v)", got, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("returned after %v", d)
	}
}

func TestDialHedgedNoAttempts(t *testing.T) {
	if _, err := DialHedged(context.Background(), hedgeDst, nil, time.Second); err == nil {
		t.Fatal("DialHedged with no attempts succeeded")
	}
}

func TestLinkErrorUnwraps(t *testing.T) {
	le := LinkError{Link: linkA, Fail: FailRefused, Err: errRefused}
	if !errors.Is(le, errRefused) {
		t.Error("LinkError does not unwrap to its Err")
	}
	if le.Error() == "" {
		t.Error("empty LinkError message")
	}
}
