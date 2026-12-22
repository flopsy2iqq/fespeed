// Package relay carries the flows that the netstack terminates out through
// the sources (spec 6.1-6.8). For every TCP SYN it classifies the flow, names
// it (sniffing the SNI or Host when the name decides the link), asks the
// balancer for a link, dials through it with hedging and pipes the bytes,
// watching the first response of TLS flows. UDP flows of one app socket share
// a mapping with one outgoing socket per link. LinkDown resets or moves the
// flows of a failed link.
package relay

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/balancer"
	"github.com/flopsy2iqq/fespeed/internal/classify"
	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/dnsproxy"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/names"
	"github.com/flopsy2iqq/fespeed/internal/sniff"
	"github.com/flopsy2iqq/fespeed/internal/stats"
)

// Source resolves a source to the parameters needed to send through it.
type Source interface {
	// Link returns the dial parameters of a live source.
	Link(id model.LinkID) (dialer.Link, bool)
}

// Health receives the connection accounting of spec 6.4.
type Health interface {
	ConnectTimeout(id model.LinkID) // counted failure for suspicion (spec 6.4 accounting)
	ConnectSuccess(id model.LinkID)
}

// Deps are the collaborators of a Relay. Balancer, Names, Classifier, Stats
// and Sources should be set; a nil one is replaced by an empty instance (a
// relay without a balancer or sources rejects every flow). Health,
// ProcLookup, DNS and WriteRaw may be nil; Now nil means time.Now and Log nil
// means slog.Default().
type Deps struct {
	Balancer   *balancer.Balancer
	Names      *names.Table
	Classifier *classify.Classifier
	Stats      *stats.Registry
	Sources    Source
	Health     Health
	ProcLookup func(proto model.Proto, localPort uint16) string // "" when unknown; may be nil
	DNS        *dnsproxy.Server
	WriteRaw   func(pkt []byte) error // towards apps (ICMP port unreachable)
	Now        func() time.Time
	Log        *slog.Logger
}

const (
	// dialBudget bounds one hedged dial (spec 6.4).
	dialBudget = 10 * time.Second
	// noHedge is the start offset of fallbacks when the decision asks for no
	// hedge: they start only when the running attempt fails retryably.
	noHedge = 100 * 365 * 24 * time.Hour

	// sniffTimeout and sniffLimit bound the SNI/Host read (spec 6.2, 6.4).
	sniffTimeout = 300 * time.Millisecond
	sniffLimit   = 16 << 10

	// Watchdog clamp (spec 6.4).
	watchdogMin = 1500 * time.Millisecond
	watchdogMax = 4 * time.Second

	// closeWait bounds how long Close waits for the flow goroutines.
	closeWait = 3 * time.Second
)

// sniffPorts are the destination ports whose SNI or Host is read (spec 6.2).
var sniffPorts = map[uint16]bool{80: true, 443: true, 8080: true, 8443: true}

// dialFunc is dialer.DialHedged; tests replace it.
type dialFunc func(ctx context.Context, dst netip.AddrPort, attempts []dialer.Attempt, budget time.Duration) (dialer.Result, error)

// tuning holds the timings of a Relay. Tests shorten them.
type tuning struct {
	watchdog    func(connectRTT time.Duration) time.Duration
	busyWait    time.Duration // first-response wait on a link that is receiving (a queue, not a block)
	busyRx      time.Duration // a link that received within this is busy
	strikeTTL   time.Duration // a busy link is penalised on the second silent first response within this
	firstSettle time.Duration // how long to wait for the rest of a split ClientHello
	maxMappings int
	sweepEvery  time.Duration
}

func defaultTuning() tuning {
	return tuning{
		watchdog:    watchdogTimeout,
		busyWait:    8 * time.Second,
		busyRx:      time.Second,
		strikeTTL:   5 * time.Minute,
		firstSettle: sniffTimeout,
		maxMappings: maxUDPMappings,
		sweepEvery:  5 * time.Second,
	}
}

// Relay forwards the flows of the netstack. It is safe for concurrent use.
type Relay struct {
	d      Deps
	log    *slog.Logger
	now    func() time.Time
	tune   tuning
	dial   dialFunc
	listen func(dialer.Link) (packetConn, error)

	ctx    context.Context // cancelled by Close
	cancel context.CancelFunc

	mu       sync.Mutex
	closed   bool
	sessions map[*tcpSession]struct{}
	strikes  map[strikeKey]time.Time // first silent response of (key, link) on a busy link
	wg       sync.WaitGroup          // flow handlers and the janitor

	udp *udpTable
}

// New returns a relay; it starts the janitor that closes idle UDP flows.
func New(d Deps) *Relay { return newRelay(d, defaultTuning()) }

func newRelay(d Deps, t tuning) *Relay {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	if d.Balancer == nil {
		d.Balancer = balancer.New(d.Now)
	}
	if d.Names == nil {
		d.Names = names.NewTable(d.Now)
	}
	if d.Classifier == nil {
		d.Classifier = classify.New(d.Now)
	}
	if d.Stats == nil {
		d.Stats = stats.New(d.Now)
	}
	if d.Sources == nil {
		d.Sources = noSources{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Relay{
		d:        d,
		log:      d.Log,
		now:      d.Now,
		tune:     t,
		dial:     dialer.DialHedged,
		listen:   listenUDP,
		ctx:      ctx,
		cancel:   cancel,
		sessions: make(map[*tcpSession]struct{}),
	}
	r.udp = newUDPTable(r)
	r.wg.Add(1)
	go r.janitor()
	return r
}

// janitor closes idle UDP flows and sockets until Close.
func (r *Relay) janitor() {
	defer r.wg.Done()
	t := time.NewTicker(r.tune.sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-t.C:
			r.udp.sweep(r.now())
		}
	}
}

// enter registers a flow handler; false when the relay is closed.
func (r *Relay) enter() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.wg.Add(1)
	return true
}

func (r *Relay) isClosed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.closed
}

// UDPEvictions returns how many UDP mappings were evicted because the limit
// of 4096 was reached (spec 6.6).
func (r *Relay) UDPEvictions() uint64 { return r.udp.evictions.Load() }

// LinkDown applies spec 6.8. osEvent=true resets every flow of the link; false resets only TCP
// flows without rx for 2 s. QUIC (UDP/443) mappings move to another link; other UDP mappings
// close and inject ICMP port unreachable to the app.
//
// With osEvent=false the 2 s rule applies to UDP sockets too: a mapping
// whose socket on the link still receives is left alone.
func (r *Relay) LinkDown(id model.LinkID, osEvent bool) {
	if id == "" {
		return
	}
	now := r.now()
	for _, f := range r.d.Stats.FlowsOn(id) {
		if f.Meta().Proto != model.ProtoTCP {
			continue
		}
		if osEvent || !receivedWithin(f.LastRx(), now, liveRx) {
			f.Abort()
		}
	}
	r.udp.linkDown(id, osEvent, now)
}

// liveRx is the passive-liveness window of spec 6.8.
const liveRx = 2 * time.Second

func receivedWithin(last, now time.Time, d time.Duration) bool {
	return !last.IsZero() && now.Sub(last) < d
}

// Close resets every flow, closes every UDP socket and waits (bounded) for
// the flow goroutines. It is safe to call more than once.
func (r *Relay) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	sessions := make([]*tcpSession, 0, len(r.sessions))
	for s := range r.sessions {
		sessions = append(sessions, s)
	}
	r.mu.Unlock()

	r.cancel()
	for _, s := range sessions {
		s.abort()
	}
	r.udp.closeAll()

	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(closeWait):
		r.log.Debug("relay: flow goroutines still running after close")
	}
}

// needSniff reports whether the SNI or Host must be read before choosing a
// link (spec 6.2, plan step 3): a web port, no unambiguous name, a bulk flow,
// and the name matters: always in Stable mode (bindings, CDN list); in Max
// mode only for the sensitive-site list, which needs a name unless every DNS
// name of the address is known and none is a sensitive site.
func (r *Relay) needSniff(dst netip.AddrPort, known bool, class model.FlowClass) bool {
	if known || class != model.ClassBulk || !sniffPorts[dst.Port()] {
		return false
	}
	if r.d.Balancer.Mode() == model.ModeStable {
		return true
	}
	candidates := r.d.Names.Names(dst.Addr())
	if len(candidates) == 0 {
		return true
	}
	for _, n := range candidates {
		if balancer.IsSensitiveSite(names.SiteKey(n)) {
			return true
		}
	}
	return false
}

// buildAttempts turns a decision into dial attempts (plan step 4): the
// decision's link at 0, then fallback i at i*HedgeAfter, or at noHedge when
// the decision asks for no hedge. Links the source cannot resolve, skip and
// repeated links are left out; offsets count the attempts kept.
func buildAttempts(d balancer.Decision, resolve func(model.LinkID) (dialer.Link, bool), skip model.LinkID) []dialer.Attempt {
	var out []dialer.Attempt
	var seen []model.LinkID
	for _, id := range append([]model.LinkID{d.Link}, d.Fallbacks...) {
		if id == "" || id == skip || slices.Contains(seen, id) {
			continue
		}
		seen = append(seen, id)
		l, ok := resolve(id)
		if !ok {
			continue
		}
		var after time.Duration
		if i := len(out); i > 0 {
			after = noHedge
			if d.HedgeAfter > 0 {
				after = time.Duration(i) * d.HedgeAfter
			}
		}
		out = append(out, dialer.Attempt{Link: l, After: after})
	}
	return out
}

// account applies the suspicion accounting of spec 6.4 (plan step 6) to a
// finished dial. When it succeeded on link B, every link whose attempt failed
// retryably or was overtaken by a hedge gets a counted timeout and B a
// success. A refusal is the destination's answer: the refusing link gets a
// success. When the dial failed everywhere the destination is to blame.
func account(h Health, res dialer.Result, err error) {
	if h == nil {
		return
	}
	if err != nil {
		var le dialer.LinkError
		if errors.As(err, &le) && le.Fail == dialer.FailRefused {
			h.ConnectSuccess(le.Link)
		}
		return
	}
	if res.Link == "" {
		return
	}
	counted := []model.LinkID{res.Link}
	timeout := func(id model.LinkID) {
		if id == "" || slices.Contains(counted, id) {
			return
		}
		counted = append(counted, id)
		h.ConnectTimeout(id)
	}
	for _, e := range res.Errors {
		if e.Fail.Retryable() {
			timeout(e.Link)
		}
	}
	for _, id := range res.Overtaken {
		timeout(id)
	}
	h.ConnectSuccess(res.Link)
}

// watchdogTimeout is the first-response deadline of spec 6.4:
// clamp(3*connectRTT + 500 ms, 1.5 s, 4 s).
func watchdogTimeout(connectRTT time.Duration) time.Duration {
	return min(max(3*connectRTT+500*time.Millisecond, watchdogMin), watchdogMax)
}

// watchable reports whether the first client bytes are a complete TLS
// ClientHello without early_data, the only first bytes the watchdog may
// replay on another link (spec 6.4).
func watchable(first []byte) bool {
	if len(first) == 0 {
		return false
	}
	res, need, err := sniff.ParseTLS(first)
	return err == nil && !need && res.ClientHello && !res.EarlyData
}

// noSources resolves nothing.
type noSources struct{}

func (noSources) Link(model.LinkID) (dialer.Link, bool) { return dialer.Link{}, false }

// strikeKey names a site on one link for the watchdog's second-strike rule.
type strikeKey struct {
	key  string
	link model.LinkID
}

// busy reports whether link received anything within busyRx: its queue, not
// a block, may be what delays a first response.
func (r *Relay) busy(link model.LinkID) bool {
	last := r.d.Stats.LastRx(link)
	return !last.IsZero() && r.now().Sub(last) < r.tune.busyRx
}

// strike records a silent first response of key on a busy link and reports
// whether it is the second within strikeTTL, which earns the penalty.
func (r *Relay) strike(key string, link model.LinkID) bool {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.strikes == nil {
		r.strikes = make(map[strikeKey]time.Time)
	}
	for k, t := range r.strikes {
		if now.Sub(t) >= r.tune.strikeTTL {
			delete(r.strikes, k)
		}
	}
	k := strikeKey{key, link}
	if t, ok := r.strikes[k]; ok && now.Sub(t) < r.tune.strikeTTL {
		delete(r.strikes, k)
		return true
	}
	r.strikes[k] = now
	return false
}
