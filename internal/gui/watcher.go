package gui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/install"
	"github.com/flopsy2iqq/fespeed/internal/ipc"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

// ServiceState is the service state as the window shows it (spec 8,
// "Состояние службы глазами GUI"). It is the "state" of gui.state and of the
// fespeed:service event.
type ServiceState string

const (
	StateConnecting   ServiceState = "connecting"    // looking for the service or its pipe
	StateNotInstalled ServiceState = "not-installed" // first launch: offer installation
	StateStopped      ServiceState = "stopped"       // the service is stopped; offer to start it
	StateStarting     ServiceState = "starting"      // SERVICE_START_PENDING
	StateRunning      ServiceState = "running"       // connected, stats arrive
	StateUnresponsive ServiceState = "unresponsive"  // connected but silent, or running without a pipe
	StateMismatch     ServiceState = "mismatch"      // the service speaks an older protocol: offer to update it
	StateOutdated     ServiceState = "outdated"      // the service speaks a newer protocol: another fespeed.exe updated it
)

// linkStateEvent is the part of the service's link.state event
// (engine.LinkStateEvent) the tray notifications use: the new state of a
// source and whether the source is in its anti-flap hold-down (spec 6.7).
type linkStateEvent struct {
	ID       model.LinkID    `json:"id"`
	To       model.LinkState `json:"to"`
	HoldDown bool            `json:"holdDown"`
}

// ServiceStatus is the payload of gui.state and of fespeed:service.
type ServiceStatus struct {
	State  ServiceState `json:"state"`
	Detail string       `json:"detail"`
}

const (
	// staleAfter marks a connected service unresponsive when no stats event
	// arrived for this long (spec 8).
	staleAfter = 5 * time.Second
	// noPipeGrace marks a service unresponsive when the SCM reports it
	// running but its pipe could not be used for this long.
	noPipeGrace = 10 * time.Second
	// stoppedGrace is how long a stopped service counts as restarting
	// before the window offers to start it (spec 8: "STOPPED — «служба
	// перезапускается», опрос 10 с; затем кнопка «Запустить»").
	stoppedGrace = 10 * time.Second
)

// observation is everything deriveStatus needs to know.
type observation struct {
	SCM       install.State
	SCMErr    error
	Connected bool          // the pipe is up and status.get answered
	Proto     int           // protocol version reported by status.get
	Silent    time.Duration // since the last stats event (or the connection) when Connected
	NoPipe    time.Duration // how long the SCM has reported Running without a usable pipe
	Stopped   time.Duration // how long the SCM has reported Stopped without a break
}

// deriveStatus is the GUI's view of the service. A live connection wins over
// the SCM state, which is polled and may lag behind.
func deriveStatus(o observation) ServiceStatus {
	if o.Connected {
		switch {
		case o.Proto > model.ProtoVersion:
			// Another fespeed.exe updated the service: installing from this
			// window would put the old version back.
			return ServiceStatus{StateOutdated, fmt.Sprintf("версия протокола службы %d, окна %d", o.Proto, model.ProtoVersion)}
		case o.Proto != model.ProtoVersion:
			return ServiceStatus{StateMismatch, fmt.Sprintf("версия протокола службы %d, окна %d", o.Proto, model.ProtoVersion)}
		case o.Silent > staleAfter:
			// A stable detail: the status is re-derived every tick and
			// only changes are published.
			return ServiceStatus{StateUnresponsive, fmt.Sprintf("нет данных от службы больше %d с", int(staleAfter/time.Second))}
		}
		return ServiceStatus{State: StateRunning}
	}
	if o.SCMErr != nil {
		return ServiceStatus{StateConnecting, "не удалось узнать состояние службы: " + o.SCMErr.Error()}
	}
	switch o.SCM {
	case install.NotInstalled:
		return ServiceStatus{State: StateNotInstalled}
	case install.Stopped:
		if o.Stopped < stoppedGrace {
			return ServiceStatus{StateStarting, "служба перезапускается"}
		}
		return ServiceStatus{State: StateStopped}
	case install.StartPending:
		return ServiceStatus{State: StateStarting}
	case install.Running:
		if o.NoPipe > noPipeGrace {
			return ServiceStatus{StateUnresponsive, "служба запущена, но канал \\\\.\\pipe\\fespeed недоступен"}
		}
	}
	return ServiceStatus{State: StateConnecting}
}

// serviceConn is the part of *ipc.Client the GUI uses.
type serviceConn interface {
	Call(ctx context.Context, cmd string, args any, out any) error
	Events() <-chan ipc.Event
	Done() <-chan struct{}
	Close() error
}

type watcherConfig struct {
	// Query reports the SCM state and process id (install.QueryState).
	Query func() (install.State, uint32, error)
	// Dial opens the pipe; verify checks the pipe server PID (ipc.Dial).
	Dial func(ctx context.Context, verify func(pid uint32) bool) (serviceConn, error)
	Now  func() time.Time // nil: time.Now
	Log  *slog.Logger     // nil: slog.Default()

	// OnStatus is called from the watcher goroutine whenever the status
	// changes. OnSnapshot is called with every snapshot of a compatible
	// service: the raw JSON for the window and the decoded value.
	// OnLinkState is called with every link.state event of a compatible
	// service, in the order the service sent it among the snapshots.
	OnStatus    func(ServiceStatus)
	OnSnapshot  func(raw json.RawMessage, s model.Snapshot)
	OnLinkState func(linkStateEvent)

	// Timings; zero means the default.
	Poll        time.Duration // SCM poll while the service is not running (1 s)
	MinBackoff  time.Duration // first redial delay (0.5 s)
	MaxBackoff  time.Duration // redial delay cap (5 s)
	Tick        time.Duration // staleness check while connected (1 s)
	DialTimeout time.Duration // pipe dial (2 s)
	CallTimeout time.Duration // status.get on connect (5 s)
}

func (c *watcherConfig) defaults() {
	set := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	set(&c.Poll, time.Second)
	set(&c.MinBackoff, 500*time.Millisecond)
	set(&c.MaxBackoff, 5*time.Second)
	set(&c.Tick, time.Second)
	set(&c.DialTimeout, 2*time.Second)
	set(&c.CallTimeout, 5*time.Second)
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
	if c.OnStatus == nil {
		c.OnStatus = func(ServiceStatus) {}
	}
	if c.OnSnapshot == nil {
		c.OnSnapshot = func(json.RawMessage, model.Snapshot) {}
	}
	if c.OnLinkState == nil {
		c.OnLinkState = func(linkStateEvent) {}
	}
}

// watcher follows the service: it polls the SCM, keeps one verified pipe
// connection, tracks liveness and hands snapshots to the window and the
// tray. All state changes happen on the goroutine running run; the
// accessors are safe for concurrent use.
type watcher struct {
	cfg  watcherConfig
	kick chan struct{}

	mu       sync.Mutex
	status   ServiceStatus
	conn     serviceConn // set while a session is up (also on mismatch)
	mismatch bool        // the service speaks another protocol
	newer    bool        // ... and a newer one than this window
	snap     *model.Snapshot
}

func newWatcher(cfg watcherConfig) *watcher {
	cfg.defaults()
	return &watcher{
		cfg:    cfg,
		kick:   make(chan struct{}, 1),
		status: ServiceStatus{State: StateConnecting},
	}
}

// Status returns the current service status.
func (w *watcher) Status() ServiceStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.status
}

// Conn returns the connection commands may be sent through, or the
// *bridgeError explaining why there is none.
func (w *watcher) Conn() (serviceConn, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case w.conn == nil:
		return nil, errNoService
	case w.newer:
		return nil, errOutdated
	case w.mismatch:
		return nil, errMismatch
	}
	return w.conn, nil
}

// Snapshot returns the last snapshot of the connected service.
func (w *watcher) Snapshot() (model.Snapshot, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.snap == nil {
		return model.Snapshot{}, false
	}
	return *w.snap, true
}

// Reconnect makes the watcher re-check the service at once, skipping the
// current poll or backoff delay (after an install or start through UAC).
func (w *watcher) Reconnect() {
	select {
	case w.kick <- struct{}{}:
	default:
	}
}

// run follows the service until ctx ends.
func (w *watcher) run(ctx context.Context) {
	var backoff time.Duration
	var noPipeSince time.Time  // first moment the SCM said Running without a usable pipe
	var stoppedSince time.Time // first moment of the current Stopped stretch
	for ctx.Err() == nil {
		scm, pid, err := w.cfg.Query()
		now := w.cfg.Now()
		if err == nil && scm == install.Stopped {
			if stoppedSince.IsZero() {
				stoppedSince = now
			}
		} else {
			stoppedSince = time.Time{}
		}
		if err != nil || scm != install.Running || pid == 0 {
			noPipeSince = time.Time{}
			backoff = 0
			obs := observation{SCM: scm, SCMErr: err}
			if !stoppedSince.IsZero() {
				obs.Stopped = now.Sub(stoppedSince)
			}
			w.publish(deriveStatus(obs))
			w.sleep(ctx, w.cfg.Poll)
			continue
		}
		if noPipeSince.IsZero() {
			noPipeSince = now
		}
		w.publish(deriveStatus(observation{SCM: scm, NoPipe: now.Sub(noPipeSince)}))

		dctx, cancel := context.WithTimeout(ctx, w.cfg.DialTimeout)
		conn, err := w.cfg.Dial(dctx, func(p uint32) bool { return p == pid })
		cancel()
		switch {
		case errors.Is(err, ipc.ErrUntrustedServer):
			// Someone else serves the pipe name; never talk to it.
			w.cfg.Log.Warn("gui: pipe server is not the fespeed service", "err", err)
		case err != nil:
			w.cfg.Log.Debug("gui: service pipe not available", "err", err)
		case w.serve(ctx, conn):
			// A session ended; look again at once, and give a restarting
			// service the full grace period before calling it unresponsive.
			backoff = 0
			noPipeSince = time.Time{}
			continue
		}
		backoff = nextBackoff(backoff, w.cfg.MinBackoff, w.cfg.MaxBackoff)
		if w.sleep(ctx, backoff) {
			backoff = 0
		}
	}
}

// sleep waits for d, a Reconnect or the end of ctx. It reports whether it
// was woken by Reconnect.
func (w *watcher) sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	case <-w.kick:
		return true
	}
	return false
}

// statusReply is the part of model.Status the watcher decodes; reading only
// these fields keeps the version check working against other versions.
type statusReply struct {
	Proto    int             `json:"proto"`
	Build    string          `json:"build"`
	Snapshot json.RawMessage `json:"snapshot"`
}

// serve runs one session on conn and closes it. It reports false when the
// handshake (status.get) failed.
func (w *watcher) serve(ctx context.Context, conn serviceConn) bool {
	defer conn.Close()

	cctx, cancel := context.WithTimeout(ctx, w.cfg.CallTimeout)
	var st statusReply
	err := conn.Call(cctx, model.CmdStatus, nil, &st)
	cancel()
	if err != nil {
		w.cfg.Log.Warn("gui: status.get failed", "err", err)
		return false
	}
	mismatch := st.Proto != model.ProtoVersion
	newer := st.Proto > model.ProtoVersion
	if mismatch {
		w.cfg.Log.Warn("gui: service protocol mismatch", "service", st.Proto, "gui", model.ProtoVersion, "build", st.Build)
	}

	w.mu.Lock()
	w.conn, w.mismatch, w.newer = conn, mismatch, newer
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		w.conn, w.mismatch, w.newer, w.snap = nil, false, false, nil
		w.mu.Unlock()
	}()

	lastLive := w.cfg.Now()
	if !mismatch && len(st.Snapshot) > 0 {
		w.snapshot(st.Snapshot)
	}
	status := func() ServiceStatus {
		return deriveStatus(observation{
			SCM:       install.Running,
			Connected: true,
			Proto:     st.Proto,
			Silent:    w.cfg.Now().Sub(lastLive),
		})
	}
	w.publish(status())

	tick := time.NewTicker(w.cfg.Tick)
	defer tick.Stop()
	events := conn.Events()
	for {
		select {
		case <-ctx.Done():
			return true
		case <-conn.Done():
			return true
		case ev, ok := <-events:
			if !ok {
				return true
			}
			switch {
			case mismatch:
				// The events of another protocol are not read.
			case ev.Event == model.EventStats:
				if w.snapshot(ev.Data) {
					lastLive = w.cfg.Now()
				}
			case ev.Event == model.EventLinkState:
				w.linkState(ev.Data)
			}
		case <-tick.C:
		}
		w.publish(status())
	}
}

// snapshot decodes and publishes one snapshot. It reports whether raw was a
// valid snapshot.
func (w *watcher) snapshot(raw json.RawMessage) bool {
	var s model.Snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		w.cfg.Log.Warn("gui: bad snapshot from the service", "err", err)
		return false
	}
	w.mu.Lock()
	w.snap = &s
	w.mu.Unlock()
	w.cfg.OnSnapshot(raw, s)
	return true
}

// linkState decodes one link.state event and hands it to OnLinkState.
func (w *watcher) linkState(raw json.RawMessage) {
	var ev linkStateEvent
	if err := json.Unmarshal(raw, &ev); err != nil {
		w.cfg.Log.Warn("gui: bad link.state event from the service", "err", err)
		return
	}
	w.cfg.OnLinkState(ev)
}

// publish stores st and reports a change through OnStatus.
func (w *watcher) publish(st ServiceStatus) {
	w.mu.Lock()
	changed := w.status != st
	w.status = st
	w.mu.Unlock()
	if changed {
		w.cfg.Log.Info("gui: service status", "state", st.State, "detail", st.Detail)
		w.cfg.OnStatus(st)
	}
}

// nextBackoff doubles d within [lo, hi].
func nextBackoff(d, lo, hi time.Duration) time.Duration {
	return min(max(2*d, lo), hi)
}
