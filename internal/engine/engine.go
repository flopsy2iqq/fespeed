// Package engine is the orchestrator of fespeed (spec 5.2, 7): it resolves the
// configured sources to adapters, probes them and runs their health machines,
// feeds the balancer, starts and stops interception (TUN, stack, relay, DNS
// proxy, WFP, routes) according to the pause reasons, answers the IPC commands
// of the GUI and publishes snapshots and events.
//
// Concurrency: one loop goroutine (Run) owns the sources, the health
// transitions and the interception. Probe callbacks only send into a channel;
// IPC commands change the configuration under a mutex and wake the loop;
// snapshots are published under their own lock.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/flopsy2iqq/fespeed/internal/balancer"
	"github.com/flopsy2iqq/fespeed/internal/classify"
	"github.com/flopsy2iqq/fespeed/internal/config"
	"github.com/flopsy2iqq/fespeed/internal/links"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/names"
	"github.com/flopsy2iqq/fespeed/internal/stats"
	"github.com/flopsy2iqq/fespeed/internal/watchdog"
)

// Options configure an Engine.
type Options struct {
	ConfigPath string            // config.DefaultPath() for the service
	ExePath    string            // os.Executable(); WFP app id
	Build      string            // version string for status.get
	Log        *slog.Logger      // nil means slog.Default()
	Persist    bool              // save config changes (service: true; run mode: false)
	Override   []string          // run mode: source aliases or GUIDs replacing config sources (first = primary unless Primary set)
	Primary    string            // run mode: alias or GUID of the primary source
	ForcePause model.PauseReason // e.g. PauseCrashLoop from the service's crash-loop breaker
}

// Event is pushed to subscribers. Data is a model.Snapshot for
// model.EventStats, a LinkStateEvent for model.EventLinkState and a
// model.Warning for model.EventWarning.
type Event struct {
	Name string // model.EventStats, model.EventLinkState, model.EventWarning
	Data any
}

// LinkStateEvent is the payload of model.EventLinkState: a source changed its
// health state.
type LinkStateEvent struct {
	ID       model.LinkID    `json:"id"`
	Alias    string          `json:"alias"`
	From     model.LinkState `json:"from"`
	To       model.LinkState `json:"to"`
	FromName string          `json:"fromName"`
	ToName   string          `json:"toName"`
	// HoldDown is true while the source is in its anti-flap hold-down (spec
	// 6.7); the tray does not notify then.
	HoldDown bool `json:"holdDown"`
	// Cause is "os" (Windows reported the adapter change), "probe" (probes,
	// passive liveness or connect accounting) or "config" (sources.set).
	Cause string `json:"cause"`
}

// Event causes of LinkStateEvent.
const (
	causeOS     = "os"
	causeProbe  = "probe"
	causeConfig = "config"
)

// subscriberBuffer is the event channel capacity of a subscriber.
const subscriberBuffer = 64

// configFileLimit is the largest config.json config.Store.Load reads (its
// maxFileSize).
const configFileLimit = 1 << 20

// The watchdog report (spec 11): the full goroutine dump goes to
// stallDumpName in the logs directory next to config.json, the log gets at
// most stallSummaryMax bytes of it.
const (
	stallDumpName   = "watchdog-stall.txt"
	stallSummaryMax = 64 << 10
)

// tuning holds the timings of an engine; tests shorten them.
type tuning struct {
	tick          time.Duration // loop tick (spec: 1 s)
	stall         time.Duration // watchdog stall (spec 11: 10 s)
	watchdogEvery time.Duration // synthetic probe period (spec 11: 2 s)
	vpnEvery      time.Duration // other-vpn check period
	warnEvery     time.Duration // OS warning refresh period
	pollEvery     time.Duration // adapter re-listing when the watcher is unavailable
	stopWait      time.Duration // bound for waiting on goroutines at teardown
	stallLog      time.Duration // bound for logging the watchdog report before the exit
	callBeat      time.Duration // loop heartbeat while a slow system call runs (osCall)
	callLimit     time.Duration // bound of one slow system call of the loop (osCall)
}

func defaultTuning() tuning {
	return tuning{
		tick:          time.Second,
		stall:         10 * time.Second,
		watchdogEvery: 2 * time.Second,
		vpnEvery:      2 * time.Second,
		warnEvery:     5 * time.Second,
		pollEvery:     5 * time.Second,
		stopWait:      5 * time.Second,
		stallLog:      2 * time.Second,
		callBeat:      time.Second,
		callLimit:     60 * time.Second,
	}
}

// Engine runs fespeed. Create it with New, then call Run once.
type Engine struct {
	o    Options
	log  *slog.Logger
	sys  system
	now  func() time.Time
	tune tuning

	store *config.Store
	res   links.Resolver // adapter adoption across GUID changes; engine loop only

	// Always-on components (all safe for concurrent use).
	names      *names.Table
	class      *classify.Classifier
	stats      *stats.Registry
	bal        *balancer.Balancer
	procLookup func(proto model.Proto, localPort uint16) string
	wd         *watchdog.Watchdog
	cands      candidateCache

	cfgMu sync.Mutex
	cfg   config.Config

	// Channels into the loop.
	msgs     chan any      // probe rounds, HTTPS results, bursts
	reconfig chan struct{} // the config changed (capacity 1)
	kick     chan struct{} // re-check bursts and pauses (capacity 1)

	baseCtx    context.Context // ends at teardown; parent of probe sessions
	baseCancel context.CancelFunc
	probeWG    sync.WaitGroup
	started    atomic.Bool

	// Loop-owned state.
	loopBeat  func() // the "engine loop" heartbeat while Run runs; osCall beats it
	calls     callGroups
	infos     []model.LinkInfo
	rts       map[model.LinkID]*runtime
	gen       uint64
	pause     *pauser
	ic        *interception
	downs     []pendingDown // flow resets waiting for flushLinkDowns
	lastPower bool
	askedOn   atomic.Bool // power.set asked for interception; applyConfig takes it

	nextBalanceLog time.Time // next "balance" log line (loop only)
	fwdWho         string    // alias of a source with forwarding, "" when none
	fwdLink        model.LinkID
	vpnWho         string // alias of the interface owning the default path, "" when none
	osWarn         osWarnings
	nextVPN        time.Time
	nextWarn       time.Time
	warnedKeys     map[string]bool
	warnings       []model.Warning

	// liveMu guards the view of the sources used by other goroutines (relay,
	// DNS proxy, ICMP proxy, health accounting, commands).
	liveMu sync.RWMutex
	live   map[model.LinkID]liveSource
	order  []model.LinkID // enabled sources in config order
	pubInf []model.LinkInfo

	lastLoop atomic.Int64                   // unix nanoseconds of the last loop packet
	wdTarget atomic.Pointer[netip.AddrPort] // TUN DNS server while interception runs
	upstream upstreamConns                  // DNS proxy connections through the best source
	// resetWarn is the text of the config-reset warning while it stands: the
	// service started from the defaults because config.json could not load.
	resetWarn atomic.Pointer[string]

	snapMu sync.RWMutex
	snap   model.Snapshot

	subMu  sync.Mutex
	subs   map[chan Event]struct{}
	closed bool
}

// New loads the configuration and prepares the engine; nothing touches the
// network until Run. In run mode (Persist false) the configuration is never
// written and interception is wanted from the start, whatever the stored
// power flag says: run exists to test interception.
func New(o Options) (*Engine, error) {
	return newEngine(o, defaultSystem(), time.Now)
}

func newEngine(o Options, sys system, now func() time.Time) (*Engine, error) {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.ConfigPath == "" {
		o.ConfigPath = config.DefaultPath()
	}
	e := &Engine{
		o:          o,
		log:        o.Log,
		sys:        sys,
		now:        now,
		tune:       defaultTuning(),
		store:      config.NewStore(o.ConfigPath),
		names:      names.NewTable(now),
		class:      classify.New(now),
		stats:      stats.New(now),
		bal:        balancer.New(now),
		msgs:       make(chan any, 256),
		reconfig:   make(chan struct{}, 1),
		kick:       make(chan struct{}, 1),
		rts:        make(map[model.LinkID]*runtime),
		pause:      newPauser(),
		warnedKeys: make(map[string]bool),
		live:       make(map[model.LinkID]liveSource),
		subs:       make(map[chan Event]struct{}),
	}
	e.cands.m = make(map[model.LinkID]candidateCheck)
	e.baseCtx, e.baseCancel = context.WithCancel(context.Background())
	e.wd = watchdog.New(e.tune.stall, e.onStall)

	cfg, err := e.loadConfig()
	if err != nil {
		if o.Persist || len(o.Override) == 0 {
			return nil, fmt.Errorf("engine: load config: %w", err)
		}
		e.log.Warn("config unreadable, run mode continues with defaults", "err", err)
		cfg = config.Default()
	}
	e.seedApps(&cfg)
	if len(o.Override) > 0 || o.Primary != "" {
		infos, err := sys.listLinks()
		if err != nil {
			return nil, fmt.Errorf("engine: list adapters: %w", err)
		}
		if err := applyOverride(&cfg, infos, o.Override, o.Primary); err != nil {
			return nil, err
		}
	}
	if !o.Persist {
		cfg.Power = true
	}
	cfg.Normalize()
	capApps(&cfg, e.log)
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("engine: config: %w", err)
	}
	e.cfg = cfg
	e.lastPower = cfg.Power
	e.bal.SetMode(cfg.Mode)
	e.bal.SetSensitivePin(cfg.SensitiveLink)
	e.class.SetApps(cfg.Apps)
	e.procLookup = sys.newProcLookup()

	switch {
	case !cfg.Power:
		e.pause.set(model.PauseOff, "")
	case o.ForcePause != model.PauseNone:
		e.pause.set(o.ForcePause, "")
	default:
		e.pause.set(model.PauseStarting, "")
	}
	e.updateWarnings()
	e.publishSnapshot(e.now())
	return e, nil
}

// loadConfig reads config.json. In service mode a file that can never load
// is moved aside and the service starts from the defaults with the
// config-reset warning: failing would stop the service before its pipe is up,
// and the GUI could not fix the settings. That covers a file that is not JSON,
// is too large or a directory, is unsafe (spec 11), or is invalid even after
// Normalize (a newer version, too many sources). A read error that goes away
// by itself (a sharing violation while an editor or a scanner holds the file,
// a failed owner read) still fails the start: the service manager's restart
// retries it, and moving the file would throw a good config away. Run mode
// returns every error, which its console shows.
func (e *Engine) loadConfig() (config.Config, error) {
	cfg, err := e.store.Load()
	switch {
	case !e.o.Persist:
		return cfg, err
	case err == nil:
		if err = cfg.Validate(); err == nil {
			return cfg, nil
		}
	case !permanentLoadError(e.store.Path(), err):
		return cfg, err
	}
	path := e.store.Path()
	moved, merr := e.sys.moveAside(path, e.now())
	var text string
	if merr != nil {
		// Continue anyway: the next save replaces the file or fails per
		// command, and the pipe stays up.
		e.log.Error("config.json cannot be loaded and could not be moved aside, starting from the defaults", "err", err, "renameErr", merr)
		text = fmt.Sprintf(textConfigResetKept, merr)
	} else {
		e.log.Error("config.json cannot be loaded, moved aside, starting from the defaults", "err", err, "movedTo", moved)
		text = fmt.Sprintf(textConfigReset, moved)
	}
	e.resetWarn.Store(&text)
	return config.Default(), nil
}

// seedApps adds model.DefaultStableApps (messengers and calls) to the
// sensitive list of a configuration written before they existed, once per
// configuration (config.SeedApps), and saves it in service mode before any
// run-mode change is applied. A failed save only warns: the defaults apply
// now, and the next start adds and saves them again.
func (e *Engine) seedApps(cfg *config.Config) {
	if !cfg.SeedApps() {
		return
	}
	e.log.Info("stable apps added to the sensitive list", "apps", model.DefaultStableApps)
	if !e.o.Persist {
		return
	}
	err := checkFileSize(*cfg)
	if err == nil {
		err = e.store.Save(*cfg)
	}
	if err != nil {
		e.log.Warn("saving the stable apps failed", "err", err)
	}
}

// permanentLoadError reports a config.Store.Load error that a retry cannot
// fix: the file is not JSON, is unsafe (config.ErrUnsafeFile), is a directory
// or is larger than Load reads. Load does not mark the last two, so they are
// read from the file itself.
func permanentLoadError(path string, err error) bool {
	var syntax *json.SyntaxError
	var typ *json.UnmarshalTypeError
	if errors.Is(err, config.ErrUnsafeFile) || errors.As(err, &syntax) || errors.As(err, &typ) {
		return true
	}
	fi, serr := os.Lstat(path)
	return serr == nil && (fi.IsDir() || fi.Mode().IsRegular() && fi.Size() > configFileLimit)
}

// Run owns every goroutine; it returns after a full teardown (interception
// stopped, WFP closed, TUN closed, multicast routes cleared) when ctx is
// cancelled. It may be called only once.
func (e *Engine) Run(ctx context.Context) error {
	if !e.started.CompareAndSwap(false, true) {
		return errors.New("engine: Run called more than once")
	}
	defer e.closeSubscribers()

	// Leftovers of a crashed run (spec 11): adapter, capture and multicast
	// routes. A forced pause (crash-loop) runs without TUN and routes, so it
	// does not touch them at all: the cleanup may be what keeps crashing, and
	// the leftover multicast routes are harmless until the next normal start.
	if e.o.ForcePause == model.PauseNone {
		if err := e.sys.tunCleanup(); err != nil {
			e.log.Warn("cleanup of a previous run failed", "err", err)
		}
	}

	var changes <-chan struct{}
	w, err := e.sys.watchLinks()
	if err != nil {
		e.log.Warn("adapter change notifications unavailable, polling instead", "err", err)
	} else {
		changes = w.Changes()
		defer w.Close()
	}
	var poll <-chan time.Time
	if changes == nil {
		pt := time.NewTicker(e.tune.pollEvery)
		defer pt.Stop()
		poll = pt.C
	}

	// The watchdog of this run (spec 11): the loop and the TUN loops beat, and
	// the synthetic DNS probe crosses the TUN while interception runs.
	wd := watchdog.New(e.tune.stall, e.onStall)
	e.wd = wd
	wdCtx, wdCancel := context.WithCancel(context.Background())
	wdDone := make(chan struct{})
	go func() {
		defer close(wdDone)
		wd.Run(wdCtx, e.watchdogProbe, e.tune.watchdogEvery)
	}()
	beat, unbeat := wd.Register("engine loop")
	e.loopBeat = beat

	e.applyConfig()
	e.refreshLinks()
	e.settle()

	tick := time.NewTicker(e.tune.tick)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			unbeat()
			e.shutdown()
			wdCancel()
			<-wdDone
			e.publishSnapshot(e.now())
			e.log.Info("engine stopped")
			return nil
		case <-tick.C:
			e.tick()
		case <-changes:
			e.refreshLinks()
			e.settle()
		case <-poll:
			e.refreshLinks()
			e.settle()
		case <-e.reconfig:
			e.applyConfig()
			e.refreshLinks()
			e.settle()
		case <-e.kick:
			e.checkBursts()
			e.settle()
		case m := <-e.msgs:
			e.handleMsg(m)
			e.settle()
		case err := <-e.stackDone():
			e.stackFailed(err)
			e.settle()
		}
		beat()
	}
}

// shutdown stops interception and every probe session. It is idempotent and
// also used by tests that drive the loop steps directly.
func (e *Engine) shutdown() {
	e.stopInterception()
	for _, rt := range e.rts {
		e.stopSession(rt)
	}
	e.baseCancel()
	done := make(chan struct{})
	go func() {
		e.probeWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(e.tune.stopWait):
		e.log.Warn("probes still running after shutdown")
	}
}

// tick is the 1 s step of the loop.
func (e *Engine) tick() {
	now := e.now()
	e.stats.Tick()
	for _, id := range e.enabledOrder() {
		rt := e.rts[id]
		if rt == nil {
			continue
		}
		e.checkSaturation(rt)
		if last := e.stats.LastRx(id); last.After(rt.lastRx) {
			rt.m.OnRx(last)
			rt.lastRx = last
		}
		rt.m.Tick(now)
		e.afterHealth(rt, causeProbe)
		e.maybeMeasure(rt, now)
	}
	e.checkFlags()
	if !now.Before(e.nextVPN) {
		e.checkOtherVPN()
		e.nextVPN = now.Add(e.tune.vpnEvery)
	}
	if !now.Before(e.nextWarn) {
		e.checkOSWarnings()
		e.nextWarn = now.Add(e.tune.warnEvery)
	}
	e.retryFirewall(now)
	e.settle()
	e.logBalance(now)
	e.emit(Event{Name: model.EventStats, Data: e.Snapshot()})
}

// The "balance" log line comes every balanceLogEvery while the sources
// receive at least balanceLogBps together over 3 s.
const (
	balanceLogEvery = 10 * time.Second
	balanceLogBps   = 1e6
)

// logBalance writes one line every balanceLogEvery while traffic flows: the
// total rate, then the rate, capacity estimate and active downloads of every
// source. It is what a field report of "the phone dropped to 0" needs. While
// idle it logs nothing and the next busy tick logs at once.
//
// Each source is the group src1, src2, ... in config order with its alias as
// a value: an alias may hold spaces and dots, which make poor keys in the
// text log, and the alias of a source never seen is empty, and slog spills a
// group with an empty name into the top level.
func (e *Engine) logBalance(now time.Time) {
	if now.Before(e.nextBalanceLog) || !e.log.Enabled(context.Background(), slog.LevelInfo) {
		return
	}
	ids := e.enabledOrder()
	rates := make([]stats.LinkRates, len(ids))
	var total float64
	for i, id := range ids {
		if e.rts[id] != nil {
			rates[i] = e.stats.Link(id)
			total += rates[i].Rx3
		}
	}
	if total < balanceLogBps {
		return
	}
	e.nextBalanceLog = now.Add(balanceLogEvery)
	parts := make([]any, 0, 2+len(ids))
	parts = append(parts, "rxMbps", mbps(total))
	for i, id := range ids {
		rt := e.rts[id]
		if rt == nil {
			continue
		}
		alias := rt.info.Alias
		if alias == "" {
			alias = string(id)
		}
		r := rates[i]
		parts = append(parts, slog.Group(fmt.Sprintf("src%d", i+1),
			"alias", alias,
			"state", rt.m.State().String(),
			"rxMbps", mbps(r.Rx3),
			"capMbps", mbps(r.CapRx),
			"bulk", r.ActiveBulk,
			"flows", r.Flows,
			"satTicks", rt.satRx,
		))
	}
	e.log.Info("balance", parts...)
}

// mbps rounds a rate in bits/s to 0.1 Mbit/s for the log.
func mbps(bps float64) float64 { return math.Round(bps/1e5) / 10 }

// settle brings everything derived from the source states up to date: the
// balancer, the flow resets of failed links, the pause decision, the
// interception details and the snapshot.
func (e *Engine) settle() {
	e.updateBalancer()
	e.flushLinkDowns()
	e.evaluate()
	e.syncInterception()
	e.syncDNSUpstream()
	e.updateWarnings()
	e.publishSnapshot(e.now())
}

// config returns a copy of the current configuration.
func (e *Engine) config() config.Config {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	return cloneConfig(e.cfg)
}

// updateConfig applies fn to a copy of the configuration, normalizes and
// validates it, saves it when Persist is set and makes it current. It
// returns the new configuration.
func (e *Engine) updateConfig(fn func(*config.Config) error) (config.Config, error) {
	e.cfgMu.Lock()
	defer e.cfgMu.Unlock()
	next := cloneConfig(e.cfg)
	if err := fn(&next); err != nil {
		return cloneConfig(e.cfg), err
	}
	next.Normalize()
	if err := next.Validate(); err != nil {
		return cloneConfig(e.cfg), fmt.Errorf("engine: config: %w", err)
	}
	if e.o.Persist {
		if err := checkFileSize(next); err != nil {
			return cloneConfig(e.cfg), err
		}
		if err := e.store.Save(next); err != nil {
			return cloneConfig(e.cfg), fmt.Errorf("engine: save config: %w", err)
		}
	}
	e.cfg = next
	return cloneConfig(next), nil
}

// checkFileSize refuses a configuration whose config.json would be larger
// than Store.Load reads: the save would succeed and the next start would
// fail. It encodes the way Store.Save does.
func checkFileSize(c config.Config) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("engine: encode config: %w", err)
	}
	if n := len(data) + 1; n > configFileLimit {
		return fmt.Errorf("engine: config would take %d bytes, more than the %d bytes a restart can load", n, configFileLimit)
	}
	return nil
}

func cloneConfig(c config.Config) config.Config {
	c.Sources = slices.Clone(c.Sources)
	c.Apps.Sensitive = slices.Clone(c.Apps.Sensitive)
	c.Apps.Bulk = slices.Clone(c.Apps.Bulk)
	return c
}

// signal wakes the loop through a capacity-1 channel without blocking.
func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// applyConfig makes the loop follow a configuration change.
func (e *Engine) applyConfig() {
	cfg := e.config()
	if asked := e.askedOn.Swap(false); cfg.Power && (asked || !e.lastPower) {
		// The user asked again: retry at once after a failed start.
		e.pause.clearError()
	}
	e.lastPower = cfg.Power
	e.bal.SetMode(cfg.Mode)
	e.bal.SetSensitivePin(cfg.SensitiveLink)
	e.class.SetApps(cfg.Apps)
}

// Subscribe returns a channel of events (buffered 64; a slow subscriber
// misses events instead of blocking the engine) and a function that ends the
// subscription and closes the channel. The channel is also closed when Run
// returns.
func (e *Engine) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, subscriberBuffer)
	e.subMu.Lock()
	defer e.subMu.Unlock()
	if e.closed {
		close(ch)
		return ch, func() {}
	}
	e.subs[ch] = struct{}{}
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			e.subMu.Lock()
			defer e.subMu.Unlock()
			if _, ok := e.subs[ch]; ok {
				delete(e.subs, ch)
				close(ch)
			}
		})
	}
}

func (e *Engine) emit(ev Event) {
	e.subMu.Lock()
	defer e.subMu.Unlock()
	for ch := range e.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (e *Engine) closeSubscribers() {
	e.subMu.Lock()
	defer e.subMu.Unlock()
	e.closed = true
	for ch := range e.subs {
		close(ch)
	}
	clear(e.subs)
}

// Snapshot returns the latest published snapshot.
func (e *Engine) Snapshot() model.Snapshot {
	e.snapMu.RLock()
	defer e.snapMu.RUnlock()
	return e.snap
}

// onStall is the watchdog verdict (spec 11): exit with code 2 without telling
// the service manager, so it counts a failure, and the capture routes of the
// frozen service go with the process. The report is written on the way out,
// but the exit never waits for it longer than tune.stallLog: a blocked log
// sink (a console stopped by a QuickEdit selection, a stuck disk) may be
// what froze the service. The full report with its goroutine dump (up to
// 64 MB) goes to its own file in the logs directory; the log gets at most
// stallSummaryMax bytes of it and the name of that file.
func (e *Engine) onStall(report string) {
	dump := filepath.Join(filepath.Dir(e.o.ConfigPath), "logs", stallDumpName)
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		_ = writeStallDump(dump, report)
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		e.log.Error("watchdog: service stalled, exiting", "dump", dump, "report", stallSummary(report))
	}()
	timeout := time.NewTimer(e.tune.stallLog)
	defer timeout.Stop()
wait:
	for range 2 {
		select {
		case <-done:
		case <-timeout.C:
			break wait
		}
	}
	e.sys.exit(2)
}

// writeStallDump replaces the dump file with report.
func writeStallDump(path, report string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	_, err = io.WriteString(f, report)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// stallSummary is the part of a watchdog report that goes to the log: the
// stalled heartbeats and the start of the dump, at most stallSummaryMax
// bytes, cut at a character boundary.
func stallSummary(report string) string {
	if len(report) <= stallSummaryMax {
		return report
	}
	cut := stallSummaryMax
	for cut > 0 && !utf8.RuneStart(report[cut]) {
		cut--
	}
	return report[:cut] + "\n... (cut, the full report is in the dump file)"
}

func exitProcess(code int) { os.Exit(code) }
