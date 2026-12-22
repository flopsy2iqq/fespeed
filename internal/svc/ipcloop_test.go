package svc

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/engine"
)

// recHandler records every log record, at every level.
type recHandler struct {
	mu   sync.Mutex
	recs []slog.Record
}

func (h *recHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *recHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.recs = append(h.recs, r.Clone())
	return nil
}
func (h *recHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recHandler) WithGroup(string) slog.Handler      { return h }

// withMessage returns the records with message msg.
func (h *recHandler) withMessage(msg string) []slog.Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []slog.Record
	for _, r := range h.recs {
		if r.Message == msg {
			out = append(out, r)
		}
	}
	return out
}

func recordAttr(r slog.Record, key string) (slog.Value, bool) {
	var v slog.Value
	found := false
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == key {
			v, found = a.Value, true
			return false
		}
		return true
	})
	return v, found
}

// fakeServer stands in for *ipc.Server. Serve blocks until ctx ends or Close
// is called, unless serveErr is set, in which case it fails at once.
type fakeServer struct {
	serveErr error

	serving   chan struct{} // closed when Serve starts
	closed    chan struct{} // closed by Close
	closeOnce sync.Once
	served    sync.Once

	mu         sync.Mutex
	broadcasts []string
	got        chan string // every broadcast event name, never blocks
}

func newFakeServer(serveErr error) *fakeServer {
	return &fakeServer{
		serveErr: serveErr,
		serving:  make(chan struct{}),
		closed:   make(chan struct{}),
		got:      make(chan string, 64),
	}
}

func (s *fakeServer) Serve(ctx context.Context) error {
	s.served.Do(func() { close(s.serving) })
	defer s.Close()
	if s.serveErr != nil {
		return s.serveErr
	}
	select {
	case <-ctx.Done():
	case <-s.closed:
	}
	return nil
}

func (s *fakeServer) Broadcast(event string, _ any) {
	s.mu.Lock()
	s.broadcasts = append(s.broadcasts, event)
	s.mu.Unlock()
	select {
	case s.got <- event:
	default:
	}
}

func (s *fakeServer) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

func (s *fakeServer) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

// fakeEvents is an engine.Subscribe stand-in that hands out one channel per
// subscription and records unsubscriptions.
type fakeEvents struct {
	mu    sync.Mutex
	subs  []chan engine.Event
	unsub int
}

func (f *fakeEvents) subscribe() (<-chan engine.Event, func()) {
	ch := make(chan engine.Event, 8)
	f.mu.Lock()
	f.subs = append(f.subs, ch)
	f.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			f.mu.Lock()
			f.unsub++
			f.mu.Unlock()
			close(ch)
		})
	}
}

// last returns the newest subscription channel.
func (f *fakeEvents) last(t *testing.T) chan engine.Event {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.subs) == 0 {
		t.Fatal("no subscription")
	}
	return f.subs[len(f.subs)-1]
}

func (f *fakeEvents) counts() (subs, unsubs int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.subs), f.unsub
}

// recordingWait replaces the backoff timer: it records each delay and returns
// at once while ctx is alive.
type recordingWait struct {
	mu     sync.Mutex
	delays []time.Duration
}

func (w *recordingWait) wait(ctx context.Context, d time.Duration) bool {
	w.mu.Lock()
	w.delays = append(w.delays, d)
	w.mu.Unlock()
	return ctx.Err() == nil
}

func (w *recordingWait) got() []time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.delays)
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func startLoop(t *testing.T, l *ipcLoop) (context.CancelFunc, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return cancel, done
}

var errSquatted = errors.New("ipc: listen \\\\.\\pipe\\fespeed: Access is denied.")

// A process that holds \\.\pipe\fespeed must not stop the service: the loop
// keeps retrying with capped exponential backoff and serves the pipe once the
// name is free, while events reach the server only after it listens.
func TestIPCLoopRetriesListenUntilPipeIsFree(t *testing.T) {
	const failures = 7
	srv := newFakeServer(nil)
	var mu sync.Mutex
	attempts := 0
	listen := func() (ipcServer, error) {
		mu.Lock()
		defer mu.Unlock()
		attempts++
		if attempts <= failures {
			return nil, errSquatted
		}
		return srv, nil
	}
	ev := &fakeEvents{}
	w := &recordingWait{}
	logs := &recHandler{}
	ownerCalls := 0
	l := &ipcLoop{
		listen:    listen,
		subscribe: ev.subscribe,
		owner: func(context.Context) (uint32, error) {
			mu.Lock()
			defer mu.Unlock()
			ownerCalls++
			return 4242, nil
		},
		log:  slog.New(logs),
		wait: w.wait,
	}
	cancel, done := startLoop(t, l)

	waitClosed(t, srv.serving, "Serve after the pipe became free")

	want := []time.Duration{
		1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
		16 * time.Second, 30 * time.Second, 30 * time.Second,
	}
	if got := w.got(); !slices.Equal(got, want) {
		t.Fatalf("backoff delays = %v, want %v", got, want)
	}

	if subs, _ := ev.counts(); subs != 1 {
		t.Fatalf("subscriptions = %d, want 1 (only once the pipe listens)", subs)
	}
	ev.last(t) <- engine.Event{Name: "stats", Data: 1}
	select {
	case name := <-srv.got:
		if name != "stats" {
			t.Fatalf("broadcast %q, want stats", name)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("event was not broadcast")
	}

	cancel()
	waitClosed(t, done, "run to return after cancel")
	if !srv.isClosed() {
		t.Fatal("server must be closed on stop")
	}
	if _, unsubs := ev.counts(); unsubs != 1 {
		t.Fatalf("unsubscriptions = %d, want 1", unsubs)
	}

	// The first failure is an error with the owner of the name; the repeats
	// are debug records so a long squat does not flood the log.
	recs := logs.withMessage(msgListenFailed)
	if len(recs) != failures {
		t.Fatalf("listen failure records = %d, want %d", len(recs), failures)
	}
	if recs[0].Level != slog.LevelError {
		t.Fatalf("first failure logged at %v, want ERROR", recs[0].Level)
	}
	if v, ok := recordAttr(recs[0], "pipe_owner_pid"); !ok || v.Uint64() != 4242 {
		t.Fatalf("first failure pipe_owner_pid = %v (present %v), want 4242", v, ok)
	}
	for i, r := range recs[1:] {
		if r.Level != slog.LevelDebug {
			t.Fatalf("failure %d logged at %v, want DEBUG", i+2, r.Level)
		}
	}
	if ownerCalls != 1 {
		t.Fatalf("owner probed %d times, want 1 (first failure only)", ownerCalls)
	}
	if got := logs.withMessage(msgListenRecovered); len(got) != 1 || got[0].Level != slog.LevelInfo {
		t.Fatalf("recovery records = %v, want one INFO", got)
	}
}

// When Serve gives up (accept keeps failing) while the service runs, the loop
// drops that server and its event pump and listens again.
func TestIPCLoopListensAgainAfterServeFails(t *testing.T) {
	broken := newFakeServer(errors.New("ipc: accept: boom"))
	good := newFakeServer(nil)
	servers := []*fakeServer{broken, good}
	var mu sync.Mutex
	listen := func() (ipcServer, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(servers) == 0 {
			return nil, errSquatted
		}
		s := servers[0]
		servers = servers[1:]
		return s, nil
	}
	ev := &fakeEvents{}
	w := &recordingWait{}
	logs := &recHandler{}
	l := &ipcLoop{listen: listen, subscribe: ev.subscribe, log: slog.New(logs), wait: w.wait}
	startLoop(t, l)

	waitClosed(t, good.serving, "Serve of the second server")
	if !broken.isClosed() {
		t.Fatal("the failed server must be closed")
	}
	if subs, unsubs := ev.counts(); subs != 2 || unsubs != 1 {
		t.Fatalf("subscriptions = %d, unsubscriptions = %d, want 2 and 1", subs, unsubs)
	}
	if got, want := w.got(), []time.Duration{time.Second}; !slices.Equal(got, want) {
		t.Fatalf("delays = %v, want %v", got, want)
	}
	if recs := logs.withMessage(msgServeFailed); len(recs) != 1 || recs[0].Level != slog.LevelError {
		t.Fatalf("serve failure records = %v, want one ERROR", recs)
	}

	ev.last(t) <- engine.Event{Name: "warning"}
	select {
	case name := <-good.got:
		if name != "warning" {
			t.Fatalf("broadcast %q, want warning", name)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("event was not broadcast to the new server")
	}
	broken.mu.Lock()
	defer broken.mu.Unlock()
	if len(broken.broadcasts) != 0 {
		t.Fatalf("the failed server got events %v", broken.broadcasts)
	}
}

// Stopping the service must not wait for the backoff timer.
func TestIPCLoopStopsDuringBackoff(t *testing.T) {
	var once sync.Once
	called := make(chan struct{})
	l := &ipcLoop{
		listen: func() (ipcServer, error) {
			once.Do(func() { close(called) })
			return nil, errSquatted
		},
		subscribe: (&fakeEvents{}).subscribe,
		log:       slog.New(&recHandler{}),
		// wait is nil: the real timer (1 s for the first retry) is used.
	}
	cancel, done := startLoop(t, l)
	waitClosed(t, called, "the first listen attempt")
	start := time.Now()
	cancel()
	waitClosed(t, done, "run to return after cancel")
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("run returned %v after cancel, want well under the 1 s backoff", d)
	}
}

func TestNextIPCRetryDelayIsCapped(t *testing.T) {
	d := ipcRetryMin
	var got []time.Duration
	for range 8 {
		got = append(got, d)
		d = nextIPCRetry(d)
	}
	want := []time.Duration{
		1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
		16 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("delays = %v, want %v", got, want)
	}
}
