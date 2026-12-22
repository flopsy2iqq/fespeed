package gui

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/install"
	"github.com/flopsy2iqq/fespeed/internal/ipc"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

func TestDeriveStatus(t *testing.T) {
	scmErr := errors.New("access denied")
	cases := []struct {
		name string
		obs  observation
		want ServiceState
	}{
		{"not installed", observation{SCM: install.NotInstalled}, StateNotInstalled},
		// Spec 8: a stopped service is "restarting" for 10 s (SCM restarts it
		// after 2 s); only then is the start button offered.
		{"stopped just now", observation{SCM: install.Stopped}, StateStarting},
		{"stopped within the grace", observation{SCM: install.Stopped, Stopped: stoppedGrace - time.Second}, StateStarting},
		{"stopped for good", observation{SCM: install.Stopped, Stopped: stoppedGrace + time.Second}, StateStopped},
		{"start pending", observation{SCM: install.StartPending}, StateStarting},
		{"stop pending", observation{SCM: install.StopPending}, StateConnecting},
		{"unknown", observation{SCM: install.Unknown}, StateConnecting},
		{"scm error", observation{SCM: install.Unknown, SCMErr: scmErr}, StateConnecting},
		{"running, pipe not up yet", observation{SCM: install.Running, NoPipe: 3 * time.Second}, StateConnecting},
		{"running, pipe dead too long", observation{SCM: install.Running, NoPipe: noPipeGrace + time.Second}, StateUnresponsive},
		{"connected and live", observation{Connected: true, Proto: model.ProtoVersion, Silent: time.Second}, StateRunning},
		{"connected but silent", observation{Connected: true, Proto: model.ProtoVersion, Silent: staleAfter + time.Second}, StateUnresponsive},
		{"connected, older service protocol", observation{Connected: true, Proto: model.ProtoVersion - 1}, StateMismatch},
		// Another fespeed.exe updated the service: this window must not offer
		// to install itself over it.
		{"connected, newer service protocol", observation{Connected: true, Proto: model.ProtoVersion + 1}, StateOutdated},
		{"outdated wins over silence", observation{Connected: true, Proto: model.ProtoVersion + 1, Silent: time.Minute}, StateOutdated},
		{"mismatch wins over silence", observation{Connected: true, Proto: 0, Silent: time.Minute}, StateMismatch},
		{"connected ignores a lagging SCM", observation{SCM: install.Stopped, Connected: true, Proto: model.ProtoVersion}, StateRunning},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := deriveStatus(c.obs)
			if got.State != c.want {
				t.Fatalf("state %q, want %q (detail %q)", got.State, c.want, got.Detail)
			}
		})
	}
}

func TestDeriveStatusDetails(t *testing.T) {
	if d := deriveStatus(observation{Connected: true, Proto: 0}).Detail; d == "" {
		t.Fatal("mismatch should explain the versions")
	}
	if d := deriveStatus(observation{Connected: true, Proto: model.ProtoVersion + 6}).Detail; d == "" {
		t.Fatal("outdated should explain the versions")
	}
	if d := deriveStatus(observation{SCMErr: errors.New("boom")}).Detail; d == "" {
		t.Fatal("an SCM error should be reported in the detail")
	}
	if d := deriveStatus(observation{Connected: true, Proto: model.ProtoVersion}).Detail; d != "" {
		t.Fatalf("running needs no detail, got %q", d)
	}
}

func TestServiceStatusJSON(t *testing.T) {
	b, err := json.Marshal(ServiceStatus{State: StateRunning})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"state":"running","detail":""}` {
		t.Fatalf("got %s", b)
	}
}

// ---- watcher loop ----

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fakeCall struct {
	cmd  string
	args any
}

// fakeConn is an in-memory serviceConn.
type fakeConn struct {
	proto  int
	events chan ipc.Event
	done   chan struct{}
	once   sync.Once

	mu      sync.Mutex
	calls   []fakeCall
	handler func(cmd string, args any) (any, error)
}

func newFakeConn(proto int) *fakeConn {
	return &fakeConn{proto: proto, events: make(chan ipc.Event, 16), done: make(chan struct{})}
}

func (c *fakeConn) Call(ctx context.Context, cmd string, args any, out any) error {
	c.mu.Lock()
	c.calls = append(c.calls, fakeCall{cmd, args})
	h := c.handler
	c.mu.Unlock()
	select {
	case <-c.done:
		return ipc.ErrClosed
	default:
	}
	var data any
	var err error
	switch {
	case h != nil:
		data, err = h(cmd, args)
	case cmd == model.CmdStatus:
		data = model.Status{Proto: c.proto, Build: "test", Snapshot: testSnapshot(model.StateUp)}
	}
	if err != nil {
		return err
	}
	if out != nil && data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			return err
		}
		return json.Unmarshal(b, out)
	}
	return nil
}

func (c *fakeConn) Events() <-chan ipc.Event { return c.events }
func (c *fakeConn) Done() <-chan struct{}    { return c.done }
func (c *fakeConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

func (c *fakeConn) callList() []fakeCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]fakeCall(nil), c.calls...)
}

func testSnapshot(states ...model.LinkState) model.Snapshot {
	s := model.Snapshot{
		Power: model.PowerState{Wanted: true, Active: true},
		Mode:  model.ModeStable,
	}
	for i, st := range states {
		s.Links = append(s.Links, model.LinkStats{
			ID:      model.LinkID([]string{"{A}", "{B}", "{C}", "{D}"}[i]),
			Alias:   []string{"Ethernet 2", "Phone", "Wi-Fi", "Other"}[i],
			Kind:    []model.LinkKind{model.KindEthernet, model.KindMobile, model.KindWiFi, model.KindOther}[i],
			Present: true,
			Enabled: true,
			State:   st,
		})
	}
	return s
}

func statsEvent(t *testing.T, s model.Snapshot) ipc.Event {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return ipc.Event{Event: model.EventStats, Data: b}
}

type harness struct {
	t     *testing.T
	clock *fakeClock
	w     *watcher

	mu       sync.Mutex
	scm      install.State
	pid      uint32
	conns    []serviceConn
	dials    int
	verify   func(uint32) bool
	statuses []ServiceStatus
	snaps    []model.Snapshot
	links    []linkStateEvent

	cancel context.CancelFunc
	done   chan struct{}
}

func newHarness(t *testing.T, scm install.State, pid uint32) *harness {
	h := &harness{t: t, clock: newFakeClock(), scm: scm, pid: pid}
	h.w = newWatcher(watcherConfig{
		Query: func() (install.State, uint32, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.scm, h.pid, nil
		},
		Dial: func(ctx context.Context, verify func(uint32) bool) (serviceConn, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.dials++
			h.verify = verify
			if len(h.conns) == 0 {
				return nil, errors.New("pipe not found")
			}
			c := h.conns[0]
			h.conns = h.conns[1:]
			return c, nil
		},
		Now: h.clock.Now,
		OnStatus: func(s ServiceStatus) {
			h.mu.Lock()
			h.statuses = append(h.statuses, s)
			h.mu.Unlock()
		},
		OnSnapshot: func(raw json.RawMessage, s model.Snapshot) {
			var check model.Snapshot
			if err := json.Unmarshal(raw, &check); err != nil {
				t.Errorf("raw snapshot is not JSON: %v", err)
			}
			h.mu.Lock()
			h.snaps = append(h.snaps, s)
			h.mu.Unlock()
		},
		OnLinkState: func(ev linkStateEvent) {
			h.mu.Lock()
			h.links = append(h.links, ev)
			h.mu.Unlock()
		},
		Poll:        5 * time.Millisecond,
		MinBackoff:  5 * time.Millisecond,
		MaxBackoff:  20 * time.Millisecond,
		Tick:        5 * time.Millisecond,
		DialTimeout: 200 * time.Millisecond,
		CallTimeout: 200 * time.Millisecond,
	})
	return h
}

func (h *harness) start() {
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.done = make(chan struct{})
	go func() {
		defer close(h.done)
		h.w.run(ctx)
	}()
	h.t.Cleanup(h.stop)
}

func (h *harness) stop() {
	if h.cancel == nil {
		return
	}
	h.cancel()
	select {
	case <-h.done:
	case <-time.After(2 * time.Second):
		h.t.Error("watcher did not stop")
	}
	h.cancel = nil
}

func (h *harness) set(scm install.State, pid uint32) {
	h.mu.Lock()
	h.scm, h.pid = scm, pid
	h.mu.Unlock()
}

func (h *harness) addConn(c serviceConn) {
	h.mu.Lock()
	h.conns = append(h.conns, c)
	h.mu.Unlock()
}

func (h *harness) dialCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dials
}

func (h *harness) snapCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.snaps)
}

func (h *harness) linkEvents() []linkStateEvent {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]linkStateEvent(nil), h.links...)
}

// linkStateIPCEvent is a link.state event as the service sends it
// (engine.LinkStateEvent).
func linkStateIPCEvent(t *testing.T, id model.LinkID, from, to model.LinkState, holdDown bool) ipc.Event {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"id": id, "alias": "Ethernet 2", "from": from, "to": to,
		"fromName": from.String(), "toName": to.String(), "holdDown": holdDown, "cause": "probe",
	})
	if err != nil {
		t.Fatal(err)
	}
	return ipc.Event{Event: model.EventLinkState, Data: b}
}

func (h *harness) lastSnap() model.Snapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.snaps[len(h.snaps)-1]
}

func (h *harness) waitFor(what string, cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			h.t.Fatalf("timed out waiting for %s (status %+v)", what, h.w.Status())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (h *harness) waitState(want ServiceState) {
	h.t.Helper()
	h.waitFor(string(want), func() bool { return h.w.Status().State == want })
	// The callback saw the same state.
	h.waitFor("OnStatus "+string(want), func() bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		return len(h.statuses) > 0 && h.statuses[len(h.statuses)-1].State == want
	})
}

func TestWatcherStartsInConnecting(t *testing.T) {
	h := newHarness(t, install.Running, 1)
	if st := h.w.Status().State; st != StateConnecting {
		t.Fatalf("initial state %q, want connecting", st)
	}
}

func TestWatcherNotInstalledDoesNotDial(t *testing.T) {
	h := newHarness(t, install.NotInstalled, 0)
	h.start()
	h.waitState(StateNotInstalled)
	time.Sleep(30 * time.Millisecond)
	if n := h.dialCount(); n != 0 {
		t.Fatalf("dialled %d times while the service is not installed", n)
	}
	if _, err := h.w.Conn(); bridgeCode(err) != codeNoService {
		t.Fatalf("Conn error %v, want %s", err, codeNoService)
	}
}

func TestWatcherStoppedAndStarting(t *testing.T) {
	h := newHarness(t, install.Stopped, 0)
	h.start()
	// The service may be restarting: no start button for the first 10 s.
	h.waitState(StateStarting)
	if d := h.w.Status().Detail; d != "служба перезапускается" {
		t.Fatalf("detail %q during the restart grace", d)
	}
	h.clock.Advance(stoppedGrace - time.Second)
	time.Sleep(20 * time.Millisecond)
	if st := h.w.Status().State; st != StateStarting {
		t.Fatalf("state %q before the grace ended, want starting", st)
	}
	h.clock.Advance(2 * time.Second)
	h.waitState(StateStopped)

	h.set(install.StartPending, 0)
	h.waitState(StateStarting)
	if d := h.w.Status().Detail; d != "" {
		t.Fatalf("START_PENDING needs no detail, got %q", d)
	}
	// Stopped again (the start failed): a new grace period begins.
	h.set(install.Stopped, 0)
	h.waitFor("restart grace", func() bool { return h.w.Status().Detail == "служба перезапускается" })
	h.clock.Advance(stoppedGrace + time.Second)
	h.waitState(StateStopped)
}

func TestWatcherConnectsVerifiesPIDAndForwardsStats(t *testing.T) {
	h := newHarness(t, install.Running, 4242)
	conn := newFakeConn(model.ProtoVersion)
	h.addConn(conn)
	h.start()
	h.waitState(StateRunning)

	h.mu.Lock()
	verify := h.verify
	h.mu.Unlock()
	if verify == nil || !verify(4242) || verify(4243) || verify(0) {
		t.Fatal("verify must accept only the service PID")
	}
	if calls := conn.callList(); len(calls) == 0 || calls[0].cmd != model.CmdStatus {
		t.Fatalf("first call should be status.get, got %+v", calls)
	}

	// The snapshot from status.get is published at once.
	h.waitFor("initial snapshot", func() bool { return h.snapCount() == 1 })

	next := testSnapshot(model.StateUp, model.StateDown)
	conn.events <- statsEvent(t, next)
	h.waitFor("stats event", func() bool { return h.snapCount() == 2 })
	if got := h.lastSnap(); len(got.Links) != 2 || got.Links[1].State != model.StateDown {
		t.Fatalf("forwarded snapshot %+v", got)
	}
	if s, ok := h.w.Snapshot(); !ok || len(s.Links) != 2 {
		t.Fatalf("Snapshot() = %+v, %v", s, ok)
	}

	// Events other than stats are not snapshots.
	conn.events <- ipc.Event{Event: model.EventLinkState, Data: json.RawMessage(`{"id":"{A}"}`)}
	time.Sleep(20 * time.Millisecond)
	if n := h.snapCount(); n != 2 {
		t.Fatalf("link.state was treated as a snapshot (%d snapshots)", n)
	}

	c, err := h.w.Conn()
	if err != nil || c != conn {
		t.Fatalf("Conn() = %v, %v", c, err)
	}
}

func TestWatcherForwardsLinkState(t *testing.T) {
	h := newHarness(t, install.Running, 7)
	conn := newFakeConn(model.ProtoVersion)
	h.addConn(conn)
	h.start()
	h.waitState(StateRunning)
	conn.events <- linkStateIPCEvent(t, "{A}", model.StateUp, model.StateDown, true)
	conn.events <- ipc.Event{Event: model.EventLinkState, Data: json.RawMessage(`not json`)}
	conn.events <- linkStateIPCEvent(t, "{B}", model.StateDown, model.StateUp, false)
	h.waitFor("link.state events", func() bool { return len(h.linkEvents()) == 2 })
	want := []linkStateEvent{
		{ID: "{A}", To: model.StateDown, HoldDown: true},
		{ID: "{B}", To: model.StateUp, HoldDown: false},
	}
	if got := h.linkEvents(); got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("link.state %+v, want %+v", got, want)
	}
}

func TestWatcherUnresponsiveWithoutStats(t *testing.T) {
	h := newHarness(t, install.Running, 7)
	conn := newFakeConn(model.ProtoVersion)
	h.addConn(conn)
	h.start()
	h.waitState(StateRunning)

	h.clock.Advance(staleAfter + time.Second)
	h.waitState(StateUnresponsive)
	// Commands still go through: the service may only be slow.
	if _, err := h.w.Conn(); err != nil {
		t.Fatalf("Conn while unresponsive: %v", err)
	}

	conn.events <- statsEvent(t, testSnapshot(model.StateUp))
	h.waitState(StateRunning)
}

func TestWatcherMismatch(t *testing.T) {
	h := newHarness(t, install.Running, 7)
	conn := newFakeConn(model.ProtoVersion - 1)
	h.addConn(conn)
	h.start()
	h.waitState(StateMismatch)
	if _, err := h.w.Conn(); bridgeCode(err) != codeMismatch {
		t.Fatalf("Conn error %v, want %s", err, codeMismatch)
	}
	conn.events <- statsEvent(t, testSnapshot(model.StateUp))
	conn.events <- linkStateIPCEvent(t, "{A}", model.StateUp, model.StateDown, false)
	time.Sleep(20 * time.Millisecond)
	if n := h.snapCount(); n != 0 {
		t.Fatalf("snapshots of an incompatible service were forwarded (%d)", n)
	}
	if n := len(h.linkEvents()); n != 0 {
		t.Fatalf("link.state events of an incompatible service were forwarded (%d)", n)
	}
	// Silence does not turn a mismatch into "unresponsive".
	h.clock.Advance(time.Minute)
	time.Sleep(20 * time.Millisecond)
	if st := h.w.Status().State; st != StateMismatch {
		t.Fatalf("state %q, want mismatch", st)
	}
}

func TestWatcherOutdated(t *testing.T) {
	h := newHarness(t, install.Running, 7)
	conn := newFakeConn(model.ProtoVersion + 1)
	h.addConn(conn)
	h.start()
	h.waitState(StateOutdated)
	if _, err := h.w.Conn(); bridgeCode(err) != codeOutdated {
		t.Fatalf("Conn error %v, want %s", err, codeOutdated)
	}
	conn.events <- statsEvent(t, testSnapshot(model.StateUp))
	time.Sleep(20 * time.Millisecond)
	if n := h.snapCount(); n != 0 {
		t.Fatalf("snapshots of an incompatible service were forwarded (%d)", n)
	}
}

func TestWatcherConnectionLoss(t *testing.T) {
	h := newHarness(t, install.Running, 7)
	conn := newFakeConn(model.ProtoVersion)
	h.addConn(conn)
	h.start()
	h.waitState(StateRunning)

	h.set(install.Stopped, 0) // crashed; the SCM will restart it
	conn.Close()
	h.waitState(StateStarting)
	if _, err := h.w.Conn(); bridgeCode(err) != codeNoService {
		t.Fatalf("Conn error %v, want %s", err, codeNoService)
	}
	if _, ok := h.w.Snapshot(); ok {
		t.Fatal("snapshot must be dropped with the connection")
	}

	// The service comes back.
	conn2 := newFakeConn(model.ProtoVersion)
	h.addConn(conn2)
	h.set(install.Running, 8)
	h.waitState(StateRunning)
	if c, _ := h.w.Conn(); c != conn2 {
		t.Fatal("watcher did not switch to the new connection")
	}
}

func TestWatcherEventsChannelClosed(t *testing.T) {
	h := newHarness(t, install.Running, 7)
	conn := newFakeConn(model.ProtoVersion)
	h.addConn(conn)
	h.start()
	h.waitState(StateRunning)
	h.set(install.Stopped, 0)
	close(conn.events) // what ipc.Client does when the pipe ends
	h.waitState(StateStarting)
}

func TestWatcherStatusFailureClosesConn(t *testing.T) {
	h := newHarness(t, install.Running, 7)
	bad := newFakeConn(model.ProtoVersion)
	bad.handler = func(cmd string, args any) (any, error) { return nil, &ipc.Error{Code: "internal", Message: "boom"} }
	good := newFakeConn(model.ProtoVersion)
	h.addConn(bad)
	h.addConn(good)
	h.start()
	h.waitState(StateRunning)
	select {
	case <-bad.Done():
	default:
		t.Fatal("a connection whose status.get failed must be closed")
	}
	if c, _ := h.w.Conn(); c != good {
		t.Fatal("watcher should have retried with a new connection")
	}
}

func TestWatcherRunningWithoutPipeBecomesUnresponsive(t *testing.T) {
	h := newHarness(t, install.Running, 7)
	h.start()
	h.waitFor("a failed dial", func() bool { return h.dialCount() >= 1 })
	if st := h.w.Status().State; st != StateConnecting {
		t.Fatalf("state %q right after a failed dial, want connecting", st)
	}
	h.clock.Advance(noPipeGrace + time.Second)
	h.waitState(StateUnresponsive)
}

func TestWatcherReconnectSkipsBackoff(t *testing.T) {
	h := newHarness(t, install.Running, 7)
	h.w.cfg.MinBackoff = time.Hour
	h.w.cfg.MaxBackoff = time.Hour
	h.start()
	h.waitFor("a failed dial", func() bool { return h.dialCount() == 1 })
	h.addConn(newFakeConn(model.ProtoVersion))
	time.Sleep(20 * time.Millisecond)
	if n := h.dialCount(); n != 1 {
		t.Fatalf("dialled again during backoff (%d)", n)
	}
	h.w.Reconnect()
	h.waitState(StateRunning)
}

func TestWatcherStopsOnCancel(t *testing.T) {
	h := newHarness(t, install.Running, 7)
	conn := newFakeConn(model.ProtoVersion)
	h.addConn(conn)
	h.start()
	h.waitState(StateRunning)
	h.stop()
	select {
	case <-conn.Done():
	default:
		t.Fatal("the connection must be closed when the watcher stops")
	}
}

func TestNextBackoff(t *testing.T) {
	lo, hi := 500*time.Millisecond, 5*time.Second
	d := time.Duration(0)
	var got []time.Duration
	for range 6 {
		d = nextBackoff(d, lo, hi)
		got = append(got, d)
	}
	want := []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 5 * time.Second, 5 * time.Second}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("backoff %v, want %v", got, want)
		}
	}
}
