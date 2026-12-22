// Package probe runs the active probes of one source (spec 6.7): a round of
// TCP handshakes every second to one Russian and one foreign target, an HTTPS
// check every 10 s, extra bursts on demand, a one-shot internet check for the
// Sources panel and the speed measurement (MeasureDownload). Every socket goes
// through dialer.DialTCP or, for the measurement's name lookup,
// dialer.DialUDP, so it is bound to the source.
package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

// Round is the result of one 1 s probe round.
type Round struct {
	Link              model.LinkID
	At                time.Time // when the round started
	Outcome           model.RoundOutcome
	RURTT, ForeignRTT time.Duration // -1 when no answer within 3 s
}

// HTTPSResult is the result of one HTTPS check.
type HTTPSResult struct {
	Link model.LinkID
	At   time.Time // when the check started
	OK   bool
}

// DefaultRU are the Russian round targets, used in turn.
var DefaultRU = []netip.AddrPort{
	netip.MustParseAddrPort("77.88.8.8:443"),
	netip.MustParseAddrPort("87.250.250.242:443"),
}

// DefaultForeign are the foreign round targets, used in turn.
var DefaultForeign = []netip.AddrPort{
	netip.MustParseAddrPort("1.1.1.1:443"),
	netip.MustParseAddrPort("8.8.8.8:443"),
	netip.MustParseAddrPort("9.9.9.9:443"),
}

const (
	defaultRoundEvery   = time.Second
	defaultRoundTimeout = 3 * time.Second
	// defaultBurstTimeout bounds one burst probe. A suspicion burst runs on a
	// link that may be saturated, where a handshake waits 1-2 s in the queue;
	// a shorter timeout would read that queue as a dead link.
	defaultBurstTimeout = 3 * time.Second
	defaultHTTPSEvery   = 10 * time.Second
	// defaultHTTPSTimeout bounds one HTTPS check: TCP, TLS and the request
	// take several round trips, which on a saturated mobile link with 1-2 s
	// of queueing need more than the 3 s of a handshake probe. It stays
	// below defaultHTTPSEvery so checks never overlap.
	defaultHTTPSTimeout = 8 * time.Second
	checkTimeout        = 2 * time.Second
	maxHTTPSBody        = 64 << 10
)

// httpsCheck is one HTTPS target and its success rule.
type httpsCheck struct {
	url string
	ok  func(status int, body []byte) bool
}

// HTTPS checks use IP-literal URLs so they need no DNS: https://1.1.1.1/cdn-cgi/trace
// (body contains "colo=") and https://8.8.8.8/resolve?name=example.com
// (status 200), alternating, with full certificate validation.
var defaultHTTPSChecks = []httpsCheck{
	{
		url: "https://1.1.1.1/cdn-cgi/trace",
		ok: func(status int, body []byte) bool {
			return status == http.StatusOK && bytes.Contains(body, []byte("colo="))
		},
	},
	{
		url: "https://8.8.8.8/resolve?name=example.com",
		ok:  func(status int, _ []byte) bool { return status == http.StatusOK },
	},
}

// dialTCP opens a probe connection through the link. Tests replace it.
var dialTCP = func(ctx context.Context, l dialer.Link, dst netip.AddrPort) (net.Conn, error) {
	c, err := dialer.DialTCP(ctx, l, dst)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Prober probes one source. Its callbacks are never called concurrently, and
// rounds are delivered in the order they started.
type Prober struct {
	onRound func(Round)
	onHTTPS func(HTTPSResult)
	log     *slog.Logger

	// Set by New and not changed afterwards (tests adjust them before use).
	ru, foreign  []netip.AddrPort
	roundEvery   time.Duration
	roundTimeout time.Duration
	burstTimeout time.Duration
	httpsEvery   time.Duration
	httpsTimeout time.Duration
	httpsChecks  []httpsCheck
	rootCAs      *x509.CertPool // nil: system roots

	mu          sync.Mutex // guards the fields below
	link        dialer.Link
	ruNext      int
	foreignNext int
	httpsNext   int

	cbMu sync.Mutex // serializes callbacks and guards round ordering
}

// New returns a prober for l. onRound and onHTTPS may be nil; log nil means
// slog.Default().
func New(l dialer.Link, onRound func(Round), onHTTPS func(HTTPSResult), log *slog.Logger) *Prober {
	if log == nil {
		log = slog.Default()
	}
	return &Prober{
		onRound:      onRound,
		onHTTPS:      onHTTPS,
		log:          log,
		ru:           slices.Clone(DefaultRU),
		foreign:      slices.Clone(DefaultForeign),
		roundEvery:   defaultRoundEvery,
		roundTimeout: defaultRoundTimeout,
		burstTimeout: defaultBurstTimeout,
		httpsEvery:   defaultHTTPSEvery,
		httpsTimeout: defaultHTTPSTimeout,
		httpsChecks:  defaultHTTPSChecks,
		link:         l,
	}
}

// SetLink changes the link used by probes started from now on (for example
// after the source got a new address or interface index).
func (p *Prober) SetLink(l dialer.Link) {
	p.mu.Lock()
	p.link = l
	p.mu.Unlock()
}

func (p *Prober) currentLink() dialer.Link {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.link
}

// nextTargets returns the next Russian and foreign targets in rotation. A
// zero AddrPort means there is no target of that kind.
func (p *Prober) nextTargets() (ru, foreign netip.AddrPort) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.ru) > 0 {
		ru = p.ru[p.ruNext%len(p.ru)]
		p.ruNext = (p.ruNext + 1) % len(p.ru)
	}
	if len(p.foreign) > 0 {
		foreign = p.foreign[p.foreignNext%len(p.foreign)]
		p.foreignNext = (p.foreignNext + 1) % len(p.foreign)
	}
	return ru, foreign
}

func (p *Prober) nextHTTPSCheck() httpsCheck {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.httpsChecks[p.httpsNext%len(p.httpsChecks)]
	p.httpsNext = (p.httpsNext + 1) % len(p.httpsChecks)
	return c
}

// Run: every 1 s start a round (own goroutine): TCP connect through the link
// to the next RU target and the next foreign target (rotating), each waits up
// to 3 s; deliver the Round when both finished. HTTPS check every 10 s. The
// first round and the first HTTPS check start at once. Returns when ctx is
// done, after every probe it started has finished; results of probes cut
// short by ctx are dropped. Run must not be called concurrently on one
// Prober, and the callbacks must not call Run.
func (p *Prober) Run(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	var wg sync.WaitGroup
	defer wg.Wait()

	seq := &roundOrder{pending: make(map[uint64]Round)}
	var started uint64
	startRound := func() {
		n := started
		started++
		l := p.currentLink()
		ru, foreign := p.nextTargets()
		at := time.Now()
		wg.Add(1)
		go func() {
			defer wg.Done()
			ruRTT, foreignRTT := pair(ctx, l, ru, foreign, p.roundTimeout)
			p.deliverRound(ctx, seq, n, Round{
				Link:       l.ID,
				At:         at,
				Outcome:    model.OutcomeOf(ruRTT >= 0, foreignRTT >= 0),
				RURTT:      ruRTT,
				ForeignRTT: foreignRTT,
			})
		}()
	}

	var httpsBusy atomic.Bool
	startHTTPS := func() {
		if len(p.httpsChecks) == 0 || !httpsBusy.CompareAndSwap(false, true) {
			return
		}
		l := p.currentLink()
		c := p.nextHTTPSCheck()
		at := time.Now()
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer httpsBusy.Store(false)
			ok := p.checkHTTPS(ctx, l, c)
			p.cbMu.Lock()
			defer p.cbMu.Unlock()
			if ctx.Err() == nil && p.onHTTPS != nil {
				p.onHTTPS(HTTPSResult{Link: l.ID, At: at, OK: ok})
			}
		}()
	}

	roundTick := time.NewTicker(p.roundEvery)
	defer roundTick.Stop()
	httpsTick := time.NewTicker(p.httpsEvery)
	defer httpsTick.Stop()
	startRound()
	startHTTPS()
	for {
		select {
		case <-ctx.Done():
			return
		case <-roundTick.C:
			startRound()
		case <-httpsTick.C:
			startHTTPS()
		}
	}
}

// roundOrder holds finished rounds until every earlier round is delivered.
// It is guarded by Prober.cbMu.
type roundOrder struct {
	next    uint64
	pending map[uint64]Round
}

func (p *Prober) deliverRound(ctx context.Context, o *roundOrder, n uint64, r Round) {
	p.cbMu.Lock()
	defer p.cbMu.Unlock()
	o.pending[n] = r
	for {
		r, ok := o.pending[o.next]
		if !ok {
			return
		}
		delete(o.pending, o.next)
		o.next++
		if ctx.Err() == nil && p.onRound != nil {
			p.onRound(r)
		}
	}
}

// Burst: n probes started gap apart, each RU+foreign with a 3 s timeout;
// returns outcomes in start order. Probes not started because ctx ended are
// RoundNone. Burst probes are not delivered as rounds.
func (p *Prober) Burst(ctx context.Context, n int, gap time.Duration) []model.RoundOutcome {
	if n <= 0 {
		return []model.RoundOutcome{}
	}
	out := make([]model.RoundOutcome, n)
	var wg sync.WaitGroup
	for i := range n {
		if i > 0 && !sleep(ctx, gap) {
			break
		}
		if ctx.Err() != nil {
			break
		}
		l := p.currentLink()
		ru, foreign := p.nextTargets()
		wg.Add(1)
		go func() {
			defer wg.Done()
			ruRTT, foreignRTT := pair(ctx, l, ru, foreign, p.burstTimeout)
			out[i] = model.OutcomeOf(ruRTT >= 0, foreignRTT >= 0)
		}()
	}
	wg.Wait()
	return out
}

// sleep waits d; false when ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Check: one-shot internet test through l (any default target within 2 s).
func Check(ctx context.Context, l dialer.Link) bool {
	targets := make([]netip.AddrPort, 0, len(DefaultRU)+len(DefaultForeign))
	targets = append(targets, DefaultRU...)
	targets = append(targets, DefaultForeign...)
	return check(ctx, l, targets, checkTimeout)
}

// check probes every target at once and reports the first answer.
func check(ctx context.Context, l dialer.Link, targets []netip.AddrPort, timeout time.Duration) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	answered := make(chan bool, len(targets)) // buffered: late probes never block
	for _, t := range targets {
		go func() { answered <- probeOne(ctx, l, t, timeout) >= 0 }()
	}
	for range targets {
		if <-answered {
			return true
		}
	}
	return false
}

// pair probes one Russian and one foreign target at the same time.
func pair(ctx context.Context, l dialer.Link, ru, foreign netip.AddrPort, timeout time.Duration) (ruRTT, foreignRTT time.Duration) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		ruRTT = probeOne(ctx, l, ru, timeout)
	}()
	foreignRTT = probeOne(ctx, l, foreign, timeout)
	<-done
	return ruRTT, foreignRTT
}

// probeOne times a TCP handshake to dst through l. It returns -1 when the
// handshake did not complete within timeout. A refusal also counts as no
// answer: the targets always listen on 443, so an RST means interference.
func probeOne(ctx context.Context, l dialer.Link, dst netip.AddrPort, timeout time.Duration) time.Duration {
	if !dst.IsValid() {
		return -1
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	c, err := dialTCP(ctx, l, dst)
	rtt := time.Since(start)
	if err != nil {
		return -1
	}
	closeAbortive(c)
	if rtt > timeout {
		return -1
	}
	return rtt
}

// closeAbortive closes a probe connection with RST instead of FIN (linger 0),
// so a probe leaves no TIME_WAIT socket holding a local port for minutes:
// rounds alone open two connections per second on every source.
func closeAbortive(c net.Conn) {
	if lc, ok := c.(interface{ SetLinger(sec int) error }); ok {
		_ = lc.SetLinger(0)
	}
	c.Close()
}

// checkHTTPS fetches c.url through l with certificate validation and applies
// the check's success rule. Redirects are not followed: a captive portal's
// redirect is a failure.
func (p *Prober) checkHTTPS(ctx context.Context, l dialer.Link, c httpsCheck) bool {
	ctx, cancel := context.WithTimeout(ctx, p.httpsTimeout)
	defer cancel()
	tr := &http.Transport{
		Proxy: nil, // probes measure the link itself
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			ap, err := netip.ParseAddrPort(addr)
			if err != nil {
				return nil, fmt.Errorf("probe: https address %q: %w", addr, err)
			}
			return dialTCP(ctx, l, ap)
		},
		TLSClientConfig:   &tls.Config{RootCAs: p.rootCAs},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		p.log.Warn("probe: bad https check url", "url", c.url, "err", err)
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		p.log.Debug("probe: https check failed", "link", l.ID, "url", c.url, "err", err)
		return false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPSBody))
	if err != nil {
		p.log.Debug("probe: https check body", "link", l.ID, "url", c.url, "err", err)
		return false
	}
	ok := c.ok(resp.StatusCode, body)
	if !ok {
		p.log.Debug("probe: https check rejected", "link", l.ID, "url", c.url, "status", resp.StatusCode)
	}
	return ok
}
