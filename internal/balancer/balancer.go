// Package balancer decides which source (link) carries a new flow (spec 6.3,
// 6.4 hedge timing, 6.5 bindings and modes). It is pure logic: the engine
// feeds it link views once per second and the relay asks it for decisions.
package balancer

import (
	"cmp"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// LinkView is the balancer's view of one source, refreshed by Update.
type LinkView struct {
	ID                   model.LinkID
	State                model.LinkState
	Suspect              bool
	Primary              bool
	SRTT, Jitter, MinRTT time.Duration // foreign stats when Up/Probing, RU stats when Limited
	LossPct              float64
	RxBps, TxBps         float64 // 3 s rates
	CapRxBps, CapTxBps   float64
	ActiveBulk           int
	SensitiveFlows       int
	Flaps1h              int // times the link went Down in the last hour
	// Measuring: the first speed measurement since the link came Up is
	// still running, so its capacity is not known yet (spec 6.3, "Замер").
	Measuring bool
	// Measured: the capacity comes from a speed measurement made since the
	// link came Up, so it counts as confirmed and is not explored.
	Measured bool
	// RxSaturated: the receive direction has queued for several seconds in
	// a row (the engine's saturation rule). The link is full whatever the
	// gap between CapRxBps (a recent peak) and RxBps, so a new bulk flow
	// gets only a share of what its flows already get.
	RxSaturated bool
}

// Request describes a new flow.
type Request struct {
	Proto    model.Proto
	Src, Dst netip.AddrPort
	Class    model.FlowClass
	Host     string // full host name when known
	Key      string // names.KeyFor(Host, Dst.Addr())
}

// Decision is the balancer's answer for one flow.
type Decision struct {
	Link       model.LinkID   // "" when there is no candidate
	Fallbacks  []model.LinkID // remaining candidates, best first
	Pinned     bool           // sensitive, binding or sensitive-site flow: no hedge while the link is Up and not suspect
	HedgeAfter time.Duration  // 0 = no hedge; otherwise start the first fallback after this delay
	Reason     string         // "local","sensitive","binding","sensitive-site","bulk","explore","only"
}

// Decision reasons.
const (
	ReasonLocal         = "local"
	ReasonSensitive     = "sensitive"
	ReasonBinding       = "binding"
	ReasonSensitiveSite = "sensitive-site"
	ReasonBulk          = "bulk"
	ReasonExplore       = "explore"
	ReasonOnly          = "only"
)

// Hedge timing (spec 6.4).
const (
	hedgeBase   = time.Second
	hedgeMinRTT = 200 * time.Millisecond
	hedgeAtOnce = time.Nanosecond
	// A healthy link running at half its capacity or more queues new SYNs
	// behind its traffic: connects through it are slow, not dead, so the
	// hedge waits at least this long.
	hedgeBusy      = 3 * time.Second
	hedgeBusyShare = 0.5
)

// linkState is what the balancer keeps per link between updates.
type linkState struct {
	view        LinkView
	idx         int       // position in the last Update, the "link number" for ties
	confirmed   bool      // capacity confirmed while Up (spec 6.3, exploration)
	missed      int       // free bulk choices since the link last got one or came Up
	pending     []pending // bulk flows assigned in the last 3 s, oldest first
	betterSince time.Time // since when the score beats S by the margin; zero when not
}

type pending struct {
	at    time.Time
	share float64 // capEff / (active + 1) at assignment time
}

// Balancer chooses links for new flows. It is safe for concurrent use.
type Balancer struct {
	mu    sync.Mutex
	now   func() time.Time
	mode  model.Mode
	links []*linkState // in Update order
	byID  map[model.LinkID]*linkState
	sLink model.LinkID
	sPin  model.LinkID // S chosen by the user; "" = automatic

	bindings  *lru[string, binding]
	penalties *lru[penaltyKey, time.Time]
	rtt       *lru[rttKey, time.Duration]
}

// New returns a balancer in Stable mode with no links. A nil now means
// time.Now.
func New(now func() time.Time) *Balancer {
	if now == nil {
		now = time.Now
	}
	return &Balancer{
		now:       now,
		mode:      model.ModeStable,
		byID:      make(map[model.LinkID]*linkState),
		bindings:  newLRU[string, binding](bindingCapacity),
		penalties: newLRU[penaltyKey, time.Time](penaltyCapacity),
		rtt:       newLRU[rttKey, time.Duration](rttCapacity),
	}
}

// SetMode switches the balancing mode; an invalid mode is ignored.
func (b *Balancer) SetMode(m model.Mode) {
	if !m.Valid() {
		return
	}
	b.mu.Lock()
	b.mode = m
	b.mu.Unlock()
}

// Mode returns the current balancing mode.
func (b *Balancer) Mode() model.Mode {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.mode
}

// Update replaces the link set. Bindings to links that are not Up are dropped immediately; links
// that disappeared are forgotten; S is re-evaluated with hysteresis (spec 6.3).
// The order of views is the link number used to break ties.
func (b *Balancer) Update(views []LinkView) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()

	links := make([]*linkState, 0, len(views))
	byID := make(map[model.LinkID]*linkState, len(views))
	for _, v := range views {
		if v.ID == "" || byID[v.ID] != nil {
			continue
		}
		l := b.byID[v.ID]
		wasUp := l != nil && l.view.State == model.StateUp
		if l == nil {
			l = &linkState{}
		}
		l.view, l.idx = v, len(links)
		isUp := v.State == model.StateUp
		if wasUp && !isUp {
			b.unbindLink(v.ID)
		}
		if !isUp || !wasUp {
			// Leaving Up, or coming (back) Up: capacity and waiting start over.
			l.confirmed, l.missed = false, 0
		}
		if confirmsCapacity(v) || (isUp && v.Measured) {
			l.confirmed = true
		}
		links = append(links, l)
		byID[v.ID] = l
	}
	for id := range b.byID {
		if byID[id] == nil {
			b.forgetLink(id)
		}
	}
	b.links, b.byID = links, byID
	b.expireTables(now)
	b.evaluateS(now)
}

// Sensitive returns S, the link shared by every new sensitive flow, or ""
// when there is no candidate. It is the pinned link while the pin holds.
func (b *Balancer) Sensitive() model.LinkID {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sLink
}

// SetSensitivePin pins S to id while id is a candidate (Up, or Limited when no link is Up); "" returns to automatic choice. A pinned link that becomes a candidate again is taken back at once.
func (b *Balancer) SetSensitivePin(id model.LinkID) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sPin = id
	b.evaluateS(b.now())
}

// Choose picks the link for a new flow (spec 6.3, 6.5) and the hedge timing
// for its connection attempt (spec 6.4).
func (b *Balancer) Choose(r Request) Decision {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.expireTables(now)

	cands := b.candidates()
	if r.Class == model.ClassLocal {
		// Local networks sit behind the primary source: use it unless it is
		// Down or still probing, even when it is Limited (spec 6.1).
		if p := b.primary(); p != nil {
			d := Decision{Link: p.view.ID, Fallbacks: idsExcept(byScore(cands), p), Pinned: true, Reason: ReasonLocal}
			d.HedgeAfter = b.hedgeAfter(d, p.view, r.Dst.Addr())
			return d
		}
	}
	if len(cands) == 0 {
		return Decision{}
	}
	var d Decision
	var chosen *linkState
	switch r.Class {
	case model.ClassLocal:
		d, chosen = b.chooseLocal(cands)
	case model.ClassSensitive, model.ClassDNS:
		d, chosen = b.chooseSensitive(r, cands, now)
	default:
		d, chosen = b.chooseBulk(r, cands, now)
	}
	d.HedgeAfter = b.hedgeAfter(d, chosen.view, r.Dst.Addr())
	return d
}

// Confirm: the first server byte arrived through link. In Stable mode (host not on the CDN list)
// or for sensitive-site keys, create or renew the 10-minute binding key->link. Learn connect RTT
// per (dst /24, link) (EWMA, LRU 4096) for HedgeAfter.
//
// Only links that are Up can be bound, and no Stable binding is made while
// an Up link's first speed measurement runs (see measuring). A live binding
// of key to another healthy link is kept: the binding belongs to the link
// that answered first and is renewed only by flows through it. It moves when
// its link is suspect (spec 6.4: a hedge that wins elsewhere moves the
// binding).
func (b *Balancer) Confirm(key, host string, link model.LinkID, dst netip.Addr, connectRTT time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.expireTables(now)

	l := b.byID[link]
	if l == nil {
		return
	}
	b.learnRTT(dst, link, connectRTT)
	if key == "" || l.view.State != model.StateUp || b.penalized(key, link, now) {
		return
	}
	if !IsSensitiveSite(key) && (b.mode != model.ModeStable || IsCDN(host) || b.measuring()) {
		return
	}
	if cur, ok := b.boundLink(key, now); ok && cur != link {
		if c := b.byID[cur]; c != nil && c.view.State == model.StateUp && !c.view.Suspect {
			return
		}
	}
	b.bind(key, link, now)
}

// measuring reports an Up link whose first speed measurement is still
// running. Until it ends the capacities are not comparable (an unmeasured
// link sits at the 5 Mbit/s floor), so Confirm makes no Stable binding: one
// made now could keep a site on the slower source for as long as the site is
// used, since every flow through the binding renews it. The flows themselves
// are placed as usual; the next flow of the site is placed again.
func (b *Balancer) measuring() bool {
	for _, l := range b.links {
		if l.view.Measuring && l.view.State == model.StateUp {
			return true
		}
	}
	return false
}

// Penalize: (key, link) is not chosen for 10 minutes; a binding of key to link is dropped.
func (b *Balancer) Penalize(key string, link model.LinkID) {
	if key == "" || link == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.penalties.put(penaltyKey{key: key, link: link}, now.Add(penaltyTTL))
	if v, ok := b.bindings.get(key); ok && v.link == link {
		b.bindings.remove(key)
	}
}

// primary returns the primary link when it is Up or Limited.
func (b *Balancer) primary() *linkState {
	for _, l := range b.links {
		if l.view.Primary && (l.view.State == model.StateUp || l.view.State == model.StateLimited) {
			return l
		}
	}
	return nil
}

// candidates returns the Up links, or the Limited links when none is Up, in
// link order (spec 6.3). Probing and Down links are never candidates.
func (b *Balancer) candidates() []*linkState {
	var up, limited []*linkState
	for _, l := range b.links {
		switch l.view.State {
		case model.StateUp:
			up = append(up, l)
		case model.StateLimited:
			limited = append(limited, l)
		}
	}
	if len(up) > 0 {
		return up
	}
	return limited
}

// byScore returns links ordered by sensitive score, ties by link order.
func byScore(links []*linkState) []*linkState {
	out := slices.Clone(links)
	slices.SortStableFunc(out, func(a, c *linkState) int {
		return cmp.Or(cmp.Compare(score(a.view), score(c.view)), cmp.Compare(a.idx, c.idx))
	})
	return out
}

// evaluateS applies the S rules (spec 6.3, 6.8): a pinned link that is a
// candidate is S; otherwise S is replaced at once when it is no longer a
// candidate, and else only by a candidate whose score has been lower by more
// than max(15 ms, 25 %) for 30 s in a row.
func (b *Balancer) evaluateS(now time.Time) {
	cands := b.candidates()
	isCand := make(map[*linkState]bool, len(cands))
	for _, c := range cands {
		isCand[c] = true
	}
	for _, l := range b.links {
		if !isCand[l] {
			l.betterSince = time.Time{}
		}
	}
	if len(cands) == 0 {
		b.sLink = ""
		return
	}
	if pin := b.byID[b.sPin]; pin != nil && isCand[pin] {
		// No hysteresis runs while the pin holds: after an unpin the
		// 30 s count starts from scratch.
		b.setS(pin)
		return
	}
	cur := b.byID[b.sLink]
	if cur == nil || !isCand[cur] {
		b.setS(byScore(cands)[0])
		return
	}
	sScore := score(cur.view)
	limit := sScore - sMargin(sScore)
	var next *linkState
	for _, c := range cands {
		if c == cur {
			continue
		}
		if score(c.view) >= limit {
			c.betterSince = time.Time{}
			continue
		}
		if c.betterSince.IsZero() {
			c.betterSince = now
		}
		if now.Sub(c.betterSince) >= sHoldTime && (next == nil || score(c.view) < score(next.view)) {
			next = c
		}
	}
	if next != nil {
		b.setS(next)
	}
}

func (b *Balancer) setS(l *linkState) {
	b.sLink = l.view.ID
	for _, x := range b.links {
		x.betterSince = time.Time{}
	}
}

// chooseLocal sends local destinations to the primary source, or to the best
// candidate when the primary is not one (spec 6.1).
func (b *Balancer) chooseLocal(cands []*linkState) (Decision, *linkState) {
	ordered := byScore(cands)
	pick := ordered[0]
	for _, c := range cands {
		if c.view.Primary {
			pick = c
			break
		}
	}
	return Decision{Link: pick.view.ID, Fallbacks: idsExcept(ordered, pick), Pinned: true, Reason: ReasonLocal}, pick
}

// chooseSensitive sends the flow to S and binds its key to S (spec 6.3).
// DNS flows, which normally never reach the balancer, go to S unbound.
func (b *Balancer) chooseSensitive(r Request, cands []*linkState, now time.Time) (Decision, *linkState) {
	ordered := byScore(cands)
	s := b.byID[b.sLink]
	if s == nil || !slices.Contains(cands, s) {
		s = ordered[0]
	}
	if r.Class == model.ClassSensitive && r.Key != "" && s.view.State == model.StateUp {
		b.bind(r.Key, s.view.ID, now)
	}
	return Decision{Link: s.view.ID, Fallbacks: idsExcept(ordered, s), Pinned: true, Reason: ReasonSensitive}, s
}

// chooseBulk places a bulk or P2P flow (spec 6.3, 6.5).
func (b *Balancer) chooseBulk(r Request, cands []*linkState, now time.Time) (Decision, *linkState) {
	set := cands
	if r.Key != "" {
		var allowed []*linkState
		for _, c := range cands {
			if !b.penalized(r.Key, c.view.ID, now) {
				allowed = append(allowed, c)
			}
		}
		if len(allowed) > 0 {
			set = allowed
		}
	}
	open, ranked := b.rankBulk(set, now)

	sensitiveSite := IsSensitiveSite(r.Key)
	if id, ok := b.boundLink(r.Key, now); ok && (sensitiveSite || (b.mode == model.ModeStable && !IsCDN(r.Host))) {
		if l := b.byID[id]; l != nil && slices.Contains(set, l) {
			return b.assign(l, ranked, true, ReasonBinding, now), l
		}
	}
	if sensitiveSite {
		return b.assign(ranked[0], ranked, true, ReasonSensitiveSite, now), ranked[0]
	}
	if len(set) == 1 {
		return b.assign(set[0], nil, false, ReasonOnly, now), set[0]
	}

	pick, reason := ranked[0], ReasonBulk
	if l := b.explorer(open); l != nil {
		pick, reason = l, ReasonExplore
	}
	for _, l := range b.links {
		if l == pick {
			l.missed = 0
		} else if l.view.State == model.StateUp {
			l.missed++
		}
	}
	return b.assign(pick, ranked, false, reason, now), pick
}

// assign records a pending bulk flow on l and builds the decision.
func (b *Balancer) assign(l *linkState, ranked []*linkState, pinned bool, reason string, now time.Time) Decision {
	b.trimPending(l, now)
	share := effectiveCap(l.view, l.view.ID == b.sLink) / float64(l.view.ActiveBulk+len(l.pending)+1)
	if len(l.pending) >= maxPendingFlows {
		l.pending = slices.Delete(l.pending, 0, len(l.pending)-maxPendingFlows+1)
	}
	l.pending = append(l.pending, pending{at: now, share: share})
	return Decision{Link: l.view.ID, Fallbacks: idsExcept(ranked, l), Pinned: pinned, Reason: reason}
}

// rankBulk orders set by expected rate. Links whose upload is saturated are
// kept out of new bulk flows while another link remains (spec 6.3); they are
// returned only at the end of ranked, as last-resort fallbacks. open holds
// the links that may take new bulk flows, best first.
func (b *Balancer) rankBulk(set []*linkState, now time.Time) (open, ranked []*linkState) {
	var free, saturated []rankItem
	for _, l := range set {
		b.trimPending(l, now)
		var sum float64
		for _, p := range l.pending {
			sum += p.share
		}
		active := l.view.ActiveBulk + len(l.pending)
		capEff := effectiveCap(l.view, l.view.ID == b.sLink)
		it := rankItem{
			link:   l,
			e:      expected(capEff, l.view.RxBps, sum, active, l.view.RxSaturated),
			cap:    capEff,
			active: active,
		}
		if txSaturated(l.view) {
			saturated = append(saturated, it)
		} else {
			free = append(free, it)
		}
	}
	if len(free) == 0 {
		free, saturated = saturated, nil
	}
	open = rankItems(free)
	ranked = append(slices.Clone(open), rankItems(saturated)...)
	return open, ranked
}

// trimPending drops pending flows older than the 3 s window.
func (b *Balancer) trimPending(l *linkState, now time.Time) {
	i := 0
	for i < len(l.pending) && now.Sub(l.pending[i].at) >= pendingWindow {
		i++
	}
	if i > 0 {
		l.pending = slices.Delete(l.pending, 0, i)
	}
}

// explorer returns the Up link with unconfirmed capacity that has missed the
// last 5 free bulk choices, the longest-waiting first, ties by link order
// (spec 6.3, exploration). Limited, suspect and queued links are never
// explored, and neither is S while it carries sensitive flows: the download
// that measures a link would fill the line its calls and games need.
func (b *Balancer) explorer(open []*linkState) *linkState {
	var pick *linkState
	for _, l := range open {
		v := l.view
		if v.State != model.StateUp || v.Suspect || l.confirmed || queued(v) || l.missed < exploreAfter {
			continue
		}
		if v.ID == b.sLink && v.SensitiveFlows > 0 {
			continue
		}
		if pick == nil || l.missed > pick.missed || (l.missed == pick.missed && l.idx < pick.idx) {
			pick = l
		}
	}
	return pick
}

// hedgeAfter is the delay before the first fallback attempt (spec 6.4): none
// with a single candidate, at once on a suspect link, none for pinned flows on
// a healthy Up link, otherwise 1 s + max(200 ms, learned connect RTT), and no
// less than 3 s on a busy link.
func (b *Balancer) hedgeAfter(d Decision, v LinkView, dst netip.Addr) time.Duration {
	switch {
	case len(d.Fallbacks) == 0:
		return 0
	case v.Suspect:
		return hedgeAtOnce
	case d.Pinned && v.State == model.StateUp:
		return 0
	}
	h := hedgeBase + max(hedgeMinRTT, b.learnedRTT(dst, v.ID))
	if busy(v) {
		h = max(h, hedgeBusy)
	}
	return h
}

// busy reports a link receiving or sending at half its capacity or more.
func busy(v LinkView) bool {
	return (v.CapRxBps > 0 && v.RxBps >= hedgeBusyShare*v.CapRxBps) ||
		(v.CapTxBps > 0 && v.TxBps >= hedgeBusyShare*v.CapTxBps)
}

// idsExcept lists the IDs of links other than skip, keeping their order.
func idsExcept(links []*linkState, skip *linkState) []model.LinkID {
	var out []model.LinkID
	for _, l := range links {
		if l != skip {
			out = append(out, l.view.ID)
		}
	}
	return out
}
