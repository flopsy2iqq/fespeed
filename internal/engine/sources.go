package engine

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/balancer"
	"github.com/flopsy2iqq/fespeed/internal/config"
	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/health"
	"github.com/flopsy2iqq/fespeed/internal/links"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/probe"
)

// Burst parameters (spec 6.7 rules 3 and 7).
const (
	burstProbes = 3
	burstGap    = 200 * time.Millisecond
)

// Speed measurement (spec 6.3, "Замер"): a source is measured when it comes
// Up from Probing or Down, and again at most every measureEvery while it
// stays Up, receives less than measureIdleBps over 3 s and carries no active
// sensitive flow (a game or a call would queue behind the download).
const (
	measureBytes   = 4 << 20
	measureTime    = 5 * time.Second
	measureEvery   = 30 * time.Minute
	measureIdleBps = 1e6
	// A source whose estimate fell below collapseShare of its reference
	// measurement is measured again once idle, after at least collapseGap:
	// it may have been a burst of queueing, and while the estimate stays low
	// no download goes there to raise it again. A measurement that confirms
	// the collapse keeps the reference and doubles the wait, up to
	// measureEvery (see measured).
	collapseShare = 0.5
	collapseGap   = 2 * time.Minute
)

// runtime is the engine's state of one enabled source. It is owned by the loop.
type runtime struct {
	id   model.LinkID
	m    *health.Machine
	info model.LinkInfo // latest OS view; kept while the adapter is absent
	seen bool           // info was filled at least once
	// found: the adapter is present in Windows; usable: it can carry traffic
	// (up, IPv4, default route) and is being probed.
	found  bool
	usable bool
	link   dialer.Link
	luid   uint64
	sess   *probeSession // nil while the source is not usable
	// bursting: a burst of sess is running.
	bursting bool
	// measuring: a speed measurement of sess is running; lastMeasure is
	// when the latest measurement of sess started, zero before the first.
	// unmeasured: the source came Up and the measurement that tells its
	// capacity has not ended; the balancer makes no Stable binding meanwhile.
	measuring  bool
	unmeasured bool
	measuredOK bool // a measurement of this session succeeded
	// measuredBps is the reference of the collapse rule: the last successful
	// measurement that did not confirm a collapse, bits/s. collapseWait is
	// the wait before the next collapse measurement, zero for collapseGap.
	measuredBps  float64
	collapseWait time.Duration
	satRx        int // consecutive ticks saturated while receiving
	satTx        int // consecutive ticks saturated while sending
	lastMeasure  time.Time
	lastRx       time.Time       // the stats LastRx last fed to the machine
	state        model.LinkState // the state last published
	downs        []time.Time     // entries into Down, oldest first, at most flapMemory
}

// Flap accounting: Flaps1h counts the entries into Down within flapWindow;
// flapMemory bounds the times kept per source.
const (
	flapWindow = time.Hour
	flapMemory = 256
)

// noteDown records an entry into Down at now.
func (rt *runtime) noteDown(now time.Time) {
	kept := rt.downs[:0]
	for _, t := range rt.downs {
		if now.Sub(t) < flapWindow {
			kept = append(kept, t)
		}
	}
	if len(kept) == flapMemory {
		kept = append(kept[:0], kept[1:]...)
	}
	rt.downs = append(kept, now)
}

// flaps returns the number of entries into Down within flapWindow of now.
func (rt *runtime) flaps(now time.Time) int {
	n := 0
	for _, t := range rt.downs {
		if now.Sub(t) < flapWindow {
			n++
		}
	}
	return n
}

// probeSession is one prober run for one address of a source. Results carry
// the generation, so those of an older session are ignored.
type probeSession struct {
	gen    uint64
	p      prober
	ctx    context.Context
	cancel context.CancelFunc
}

// Loop messages from probe goroutines.
type roundMsg struct {
	id  model.LinkID
	gen uint64
	r   probe.Round
}

type httpsMsg struct {
	id  model.LinkID
	gen uint64
	r   probe.HTTPSResult
}

type burstMsg struct {
	id   model.LinkID
	gen  uint64
	outs []model.RoundOutcome
}

// measureMsg is the result of a speed measurement: bps when err is nil.
type measureMsg struct {
	id  model.LinkID
	gen uint64
	bps float64
	err error
}

// liveSource is the view of a source shared with other goroutines.
type liveSource struct {
	link    dialer.Link
	info    model.LinkInfo
	usable  bool
	primary bool
	m       *health.Machine
}

// refreshLinks re-lists the adapters, adopts sources whose GUID changed and
// reconciles the runtimes with the configuration (spec 6.12, review focus 1).
func (e *Engine) refreshLinks() {
	infos, err := e.sys.listLinks()
	if err != nil {
		e.log.Warn("listing adapters failed", "err", err)
	} else {
		e.infos = infos
	}
	cfg := e.config()
	// The Resolver adopts only adapters that are new to this run, never one
	// that sat next to the source (a second identical dongle).
	found, adopted := e.res.Resolve(e.now(), cfg.Sources, e.infos)
	if len(adopted) > 0 {
		e.adopt(adopted)
		cfg = e.config()
		found, _ = links.Resolve(cfg.Sources, e.infos)
	}
	e.reconcile(cfg, found)
	e.checkFlags()
	e.checkOtherVPN()
}

// adopt rewrites the GUIDs of sources whose adapter came back under a new
// GUID with the same fingerprint (spec 6.12).
func (e *Engine) adopt(adopted map[model.LinkID]model.LinkInfo) {
	_, err := e.updateConfig(func(c *config.Config) error {
		for i, s := range c.Sources {
			info, ok := adopted[s.GUID]
			if !ok {
				continue
			}
			id := model.NormalizeLinkID(string(info.ID))
			e.log.Info("source adopted under a new GUID", "old", s.GUID, "new", id, "alias", info.Alias, "description", info.Description)
			c.Sources[i].GUID = id
			c.Sources[i].Fingerprint = info.Fingerprint
		}
		return nil
	})
	if err != nil {
		e.log.Error("storing adopted source GUIDs failed", "err", err)
	}
}

// reconcile makes the runtimes match the enabled sources and the adapters
// present now: new sources start in Probing, vanished or unusable ones go
// Down by OS event and lose their flows, address changes reset the flows and
// re-probe through the new address.
func (e *Engine) reconcile(cfg config.Config, found map[model.LinkID]model.LinkInfo) {
	now := e.now()
	enabled := make(map[model.LinkID]bool)
	for _, s := range cfg.Sources {
		if s.Enabled {
			enabled[s.GUID] = true
		}
	}
	for id, rt := range e.rts {
		if !enabled[id] {
			e.removeRuntime(rt)
		}
	}
	for _, s := range cfg.Sources {
		if !s.Enabled {
			continue
		}
		info, present := found[s.GUID]
		rt := e.rts[s.GUID]
		created := rt == nil
		if created {
			rt = &runtime{id: s.GUID, m: health.NewMachine(now), state: model.StateProbing}
			e.rts[s.GUID] = rt
			e.stats.AddLink(s.GUID)
		}
		if present {
			rt.info, rt.seen = info, true
		}
		rt.found = present
		usable := present && info.Usable()
		if !usable {
			if created {
				rt.m.OnOSDown(now)
				rt.state = rt.m.State()
			} else if rt.usable {
				e.log.Info("source lost", "id", s.GUID, "alias", rt.info.Alias, "present", present)
				e.stopSession(rt)
				rt.m.OnOSDown(now)
				e.linkDown(s.GUID, true)
			}
			rt.usable = false
			e.afterHealth(rt, causeOS)
			continue
		}
		l := dialer.Link{ID: s.GUID, IPv4: info.IPv4, IfIndex: info.IfIndex}
		switch {
		case created:
			e.log.Info("source added", "id", s.GUID, "alias", info.Alias, "ipv4", info.IPv4)
			rt.link, rt.luid = l, info.LUID
			e.startSession(rt)
		case !rt.usable:
			e.log.Info("source back", "id", s.GUID, "alias", info.Alias, "ipv4", info.IPv4)
			rt.m.OnOSUp(now)
			rt.link, rt.luid = l, info.LUID
			e.startSession(rt)
		case l != rt.link || info.LUID != rt.luid:
			// Flows bound to the old address or interface are dead; never
			// dial through a stale ifIndex.
			e.log.Info("source changed address", "id", s.GUID, "alias", info.Alias, "old", rt.link.IPv4, "new", info.IPv4)
			e.stopSession(rt)
			e.linkDown(s.GUID, true)
			rt.m.OnOSUp(now)
			rt.link, rt.luid = l, info.LUID
			e.startSession(rt)
		}
		rt.usable = true
		e.afterHealth(rt, causeOS)
	}
	e.publishLive(cfg)
}

// removeRuntime forgets a source that was removed or disabled: it is handled
// like a Down reported by Windows (spec 6.12).
func (e *Engine) removeRuntime(rt *runtime) {
	e.log.Info("source removed", "id", rt.id, "alias", rt.info.Alias)
	e.stopSession(rt)
	e.linkDown(rt.id, true)
	e.stats.RemoveLink(rt.id)
	delete(e.rts, rt.id)
	if rt.state != model.StateDown {
		e.emitState(rt, rt.state, model.StateDown, causeConfig)
	}
}

func (e *Engine) startSession(rt *runtime) {
	e.gen++
	gen, id := e.gen, rt.id
	ctx, cancel := context.WithCancel(e.baseCtx)
	send := func(m any) {
		select {
		case e.msgs <- m:
		case <-ctx.Done():
		}
	}
	p := e.sys.newProber(rt.link,
		func(r probe.Round) { send(roundMsg{id: id, gen: gen, r: r}) },
		func(r probe.HTTPSResult) { send(httpsMsg{id: id, gen: gen, r: r}) },
		e.log.With("source", id))
	rt.sess = &probeSession{gen: gen, p: p, ctx: ctx, cancel: cancel}
	rt.bursting, rt.measuring, rt.unmeasured, rt.measuredOK = false, false, false, false
	rt.measuredBps, rt.collapseWait, rt.satRx, rt.satTx = 0, 0, 0, 0
	// A new session is a new address or interface: its speed is not known.
	rt.lastMeasure = time.Time{}
	e.probeWG.Add(1)
	go func() {
		defer e.probeWG.Done()
		p.Run(ctx)
	}()
	e.maybeBurst(rt)
}

func (e *Engine) stopSession(rt *runtime) {
	if rt.sess == nil {
		return
	}
	rt.sess.cancel()
	rt.sess = nil
	rt.bursting, rt.measuring, rt.unmeasured, rt.measuredOK = false, false, false, false
}

// startMeasure starts a speed measurement of rt's session, at most one per
// source at a time. The session's end cancels it; its result comes back to
// the loop as a measureMsg. first marks the measurement that tells the
// capacity of a source that just came Up or was not measured in this session
// yet; one already running stands in for it.
func (e *Engine) startMeasure(rt *runtime, first bool) {
	s := rt.sess
	if s == nil {
		return
	}
	if first {
		rt.unmeasured = true
	}
	if rt.measuring {
		return
	}
	rt.measuring = true
	rt.lastMeasure = e.now()
	id, l, measure := rt.id, rt.link, e.sys.measureDownload
	e.probeWG.Add(1)
	go func() {
		defer e.probeWG.Done()
		bps, err := measure(s.ctx, l, measureBytes, measureTime)
		select {
		case e.msgs <- measureMsg{id: id, gen: s.gen, bps: bps, err: err}:
		case <-s.ctx.Done():
		}
	}()
}

// maybeMeasure repeats the speed measurement of an Up source that is idle
// once measureEvery passed since the previous one started. Idle means less
// than measureIdleBps over 3 s and no sensitive flow that received anything
// in the last 5 s: games and calls need far less than 1 Mbit/s, and the
// download would fill the queue their packets wait in.
func (e *Engine) maybeMeasure(rt *runtime, now time.Time) {
	if rt.state != model.StateUp || rt.sess == nil || rt.measuring || !e.config().Power {
		return
	}
	rates := e.stats.Link(rt.id)
	if rates.Rx3 >= measureIdleBps || rates.ActiveSensitive > 0 {
		return
	}
	due := rt.lastMeasure.IsZero() || now.Sub(rt.lastMeasure) >= measureEvery
	collapsed := rt.measuredBps > 0 && rates.CapRx < collapseShare*rt.measuredBps &&
		now.Sub(rt.lastMeasure) >= max(rt.collapseWait, collapseGap)
	if !due && !collapsed {
		return
	}
	e.startMeasure(rt, rt.lastMeasure.IsZero())
}

// mayMeasure reports whether a source that just came Up may be measured: not
// while fespeed is switched off, and not again within measureFlapGap, so a
// flapping source does not download the test file on every flap.
func (e *Engine) mayMeasure(rt *runtime) bool {
	if !e.config().Power {
		return false
	}
	return rt.lastMeasure.IsZero() || e.now().Sub(rt.lastMeasure) >= measureFlapGap
}

// measureFlapGap is the shortest time between two measurements of a source
// that goes Down and Up again within one session.
const measureFlapGap = 5 * time.Minute

// measured applies the result of a speed measurement: the receive capacity
// estimate starts from it. A failure keeps the estimate; the next try comes
// with the periodic measurement.
func (e *Engine) measured(rt *runtime, m measureMsg) {
	if m.err != nil {
		e.log.Info("source speed measurement failed", "id", rt.id, "alias", rt.info.Alias, "err", m.err)
		return
	}
	e.stats.SetMeasured(rt.id, m.bps)
	rt.measuredOK = true
	if rt.measuredBps > 0 && m.bps < collapseShare*rt.measuredBps {
		// The collapse is real for now. Taking this as the reference would
		// end the collapse measurements: an idle phone measured in the
		// middle of a stall then stayed at the stall's rate for half an
		// hour after its cell recovered, while downloads went to the
		// cable. The reference stays, and each confirmation doubles the
		// wait, so a lasting drop costs a few measurements, not one every
		// collapseGap.
		rt.collapseWait = min(2*max(rt.collapseWait, collapseGap), measureEvery)
	} else {
		rt.measuredBps, rt.collapseWait = m.bps, 0
	}
	e.log.Info("source speed measured", "id", rt.id, "alias", rt.info.Alias, "mbps", math.Round(m.bps/1e5)/10)
}

// maybeBurst starts the burst the health machine asks for (spec 6.7 rules 3
// and 7), at most one per source at a time.
func (e *Engine) maybeBurst(rt *runtime) {
	s := rt.sess
	if s == nil || rt.bursting || !rt.m.WantBurst() {
		return
	}
	rt.bursting = true
	id := rt.id
	e.probeWG.Add(1)
	go func() {
		defer e.probeWG.Done()
		outs := s.p.Burst(s.ctx, burstProbes, burstGap)
		select {
		case e.msgs <- burstMsg{id: id, gen: s.gen, outs: outs}:
		case <-s.ctx.Done():
		}
	}()
}

// checkBursts starts any burst a health machine wants (after suspicion was
// raised by the relay's connect accounting).
func (e *Engine) checkBursts() {
	for _, rt := range e.rts {
		e.maybeBurst(rt)
	}
}

// handleMsg applies a probe result from the current session of a source.
func (e *Engine) handleMsg(msg any) {
	now := e.now()
	switch m := msg.(type) {
	case roundMsg:
		if rt := e.sessionOf(m.id, m.gen); rt != nil {
			rt.m.OnRound(now, m.r.Outcome, m.r.RURTT, m.r.ForeignRTT)
			e.afterHealth(rt, causeProbe)
		}
	case httpsMsg:
		if rt := e.sessionOf(m.id, m.gen); rt != nil {
			rt.m.OnHTTPS(now, m.r.OK)
		}
	case burstMsg:
		if rt := e.sessionOf(m.id, m.gen); rt != nil {
			rt.bursting = false
			rt.m.OnBurst(now, m.outs)
			e.afterHealth(rt, causeProbe)
		}
	case measureMsg:
		if rt := e.sessionOf(m.id, m.gen); rt != nil {
			rt.measuring, rt.unmeasured = false, false
			e.measured(rt, m)
		}
	}
}

func (e *Engine) sessionOf(id model.LinkID, gen uint64) *runtime {
	rt := e.rts[id]
	if rt == nil || rt.sess == nil || rt.sess.gen != gen {
		return nil
	}
	return rt
}

// afterHealth publishes a state change of rt, schedules the reset of the quiet
// flows of a link that went Down by probes (spec 6.8), measures the speed of
// a source that came Up from Probing or Down (spec 6.3) and starts a wanted
// burst.
func (e *Engine) afterHealth(rt *runtime, cause string) {
	st := rt.m.State()
	if st != rt.state {
		prev := rt.state
		rt.state = st
		// Up reads the foreign probes, Limited the Russian ones: the
		// saturated ticks in a row count again on the new state's probes.
		rt.satRx, rt.satTx = 0, 0
		if st == model.StateDown {
			rt.noteDown(e.now())
			if cause == causeProbe {
				e.linkDown(rt.id, false)
			}
		}
		e.log.Info("source state", "id", rt.id, "alias", rt.info.Alias, "from", prev.String(), "to", st.String(), "cause", cause)
		e.emitState(rt, prev, st, cause)
		if st == model.StateUp && (prev == model.StateProbing || prev == model.StateDown) && e.mayMeasure(rt) {
			e.startMeasure(rt, true)
		}
	}
	e.maybeBurst(rt)
}

func (e *Engine) emitState(rt *runtime, from, to model.LinkState, cause string) {
	e.emit(Event{Name: model.EventLinkState, Data: LinkStateEvent{
		ID:       rt.id,
		Alias:    rt.info.Alias,
		From:     from,
		To:       to,
		FromName: from.String(),
		ToName:   to.String(),
		HoldDown: e.now().Before(rt.m.HoldDownUntil()),
		Cause:    cause,
	}})
}

// pendingDown is a flow reset waiting for flushLinkDowns.
type pendingDown struct {
	id      model.LinkID
	osEvent bool
}

// linkDown schedules the reset of a link's flows (spec 6.8) when interception
// runs. The relay is told only by flushLinkDowns, once the live source view
// and the balancer show the change: the apps reconnect at once, and their new
// flows must neither dial through a stale address or interface index nor be
// placed on a link that just went Down (review focus 1).
func (e *Engine) linkDown(id model.LinkID, osEvent bool) {
	if e.ic != nil && e.ic.relay != nil {
		e.downs = append(e.downs, pendingDown{id: id, osEvent: osEvent})
	}
}

// flushLinkDowns hands the scheduled resets to the relay. It runs after
// publishLive and updateBalancer.
func (e *Engine) flushLinkDowns() {
	downs := e.downs
	e.downs = nil
	if e.ic == nil || e.ic.relay == nil {
		return
	}
	for _, d := range downs {
		e.ic.relay.LinkDown(d.id, d.osEvent)
	}
}

// enabledOrder returns the enabled sources in config order.
func (e *Engine) enabledOrder() []model.LinkID {
	e.liveMu.RLock()
	defer e.liveMu.RUnlock()
	return slices.Clone(e.order)
}

// publishLive shares the current source view with the other goroutines.
func (e *Engine) publishLive(cfg config.Config) {
	live := make(map[model.LinkID]liveSource, len(e.rts))
	var order []model.LinkID
	for _, s := range cfg.Sources {
		rt := e.rts[s.GUID]
		if !s.Enabled || rt == nil {
			continue
		}
		order = append(order, s.GUID)
		live[s.GUID] = liveSource{link: rt.link, info: rt.info, usable: rt.usable, primary: s.Primary, m: rt.m}
	}
	e.liveMu.Lock()
	e.live, e.order, e.pubInf = live, order, slices.Clone(e.infos)
	e.liveMu.Unlock()
}

// Saturation (capacity estimate, spec 6.3): a source whose probes queue,
// SRTT and the newest probe answer both more than saturationDelay above the
// 5-minute minimum, while it carries at least saturationLoad of its estimated
// capacity in a direction is full in that direction. A queue while active
// downloads receive and the upload is not loaded is a full receive direction
// too, at any share of the estimate: the capacity fell below what the
// estimate remembers (see checkSaturation).
const (
	saturationDelay = 30 * time.Millisecond
	saturationLoad  = 0.5
	// saturationTicks consecutive saturated ticks are needed: LTE queues for
	// a moment under almost any load, and only a lasting queue says the link
	// is full.
	saturationTicks = 5
)

// checkSaturation runs after stats.Tick: once a direction has been saturated
// for saturationTicks ticks in a row, its capacity estimate drops to the peak
// 3 s rate of the last 10 s (stats.Saturated) instead of decaying 2 %/min
// from an earlier peak, so the balancer stops seeing room on a link that has
// none. The peak, not the current rate: a bursty download dips between
// chunks, and following the dips walked a 40 Mbit/s phone below a 5 Mbit/s
// cable, after which no download went to the phone again. Up sources use the foreign probes,
// Limited ones the Russian probes; other states carry no traffic.
//
// The newest answer must show the queue too: when downloads wind down the
// queue drains at once while the smoothed SRTT stays high for several
// seconds, and the falling rate of that tail is demand, not capacity.
// Following it would walk the estimate down to the floor tick by tick.
//
// The receive direction also counts when it carries less than saturationLoad
// of its estimate, as long as bulk flows are receiving and the upload is not
// the loaded direction: a phone measured at 40 Mbit/s whose cell now gives 8
// queues at 20 % of its estimate, and the 2 %/min decay alone took half an
// hour to notice while every new download went there. Upload-bound queues
// (Tx3 at saturationLoad of CapTx or more) keep the old rule for receiving.
//
// Nothing counts while a speed measurement runs: its download queues the
// link, and its bytes never reach the registry, so the rates say nothing
// about the capacity; the result replaces the estimate anyway.
func (e *Engine) checkSaturation(rt *runtime) {
	var rs *health.RTTStats
	switch rt.m.State() {
	case model.StateUp:
		rs = rt.m.Foreign()
	case model.StateLimited:
		rs = rt.m.RU()
	default:
		rt.satRx, rt.satTx = 0, 0
		return
	}
	minRTT := rs.MinRTT()
	if rt.measuring || rs.Samples() == 0 || minRTT <= 0 || rs.SRTT()-minRTT <= saturationDelay || rs.Last()-minRTT <= saturationDelay {
		rt.satRx, rt.satTx = 0, 0
		return
	}
	rates := e.stats.Link(rt.id)
	txLoaded := rates.Tx3 >= saturationLoad*rates.CapTx
	rxLoaded := rates.Rx3 >= saturationLoad*rates.CapRx || (rates.ActiveBulk > 0 && !txLoaded)
	rt.satRx = countUp(rt.satRx, rxLoaded)
	rt.satTx = countUp(rt.satTx, txLoaded)
	if rt.satRx >= saturationTicks {
		e.stats.Saturated(rt.id, true)
	}
	if rt.satTx >= saturationTicks {
		e.stats.Saturated(rt.id, false)
	}
}

// countUp counts consecutive true ticks.
func countUp(n int, on bool) int {
	if on {
		return n + 1
	}
	return 0
}

// updateBalancer feeds the balancer the current view of every enabled source.
func (e *Engine) updateBalancer() {
	e.bal.Update(e.linkViews())
}

// linkViews returns the balancer's view of every enabled source, in config
// order.
func (e *Engine) linkViews() []balancer.LinkView {
	now := e.now()
	var views []balancer.LinkView
	for _, id := range e.enabledOrder() {
		rt := e.rts[id]
		if rt == nil {
			continue
		}
		st := rt.m.State()
		rs := rt.m.Foreign()
		if st == model.StateLimited {
			rs = rt.m.RU()
		}
		rates := e.stats.Link(id)
		views = append(views, balancer.LinkView{
			ID:             id,
			State:          st,
			Suspect:        rt.m.Suspect(),
			Primary:        e.isPrimary(id),
			SRTT:           rs.SRTT(),
			Jitter:         rs.Jitter(),
			MinRTT:         rs.MinRTT(),
			LossPct:        rs.LossPct(),
			RxBps:          rates.Rx3,
			TxBps:          rates.Tx3,
			CapRxBps:       rates.CapRx,
			CapTxBps:       rates.CapTx,
			ActiveBulk:     rates.ActiveBulk,
			SensitiveFlows: rates.Sensitive,
			Flaps1h:        rt.flaps(now),
			Measuring:      rt.unmeasured,
			Measured:       rt.measuredOK,
			RxSaturated:    rt.satRx >= saturationTicks,
		})
	}
	return views
}

func (e *Engine) isPrimary(id model.LinkID) bool {
	e.liveMu.RLock()
	defer e.liveMu.RUnlock()
	return e.live[id].primary
}

// healthCounts summarizes the health of the enabled sources.
func (e *Engine) healthCounts() (anyUp, anyLimited, anyProbing bool) {
	for _, rt := range e.rts {
		switch rt.m.State() {
		case model.StateUp:
			anyUp = true
		case model.StateLimited:
			anyLimited = true
		case model.StateProbing:
			anyProbing = true
		}
	}
	return anyUp, anyLimited, anyProbing
}

// usableLUIDs returns the interface LUIDs of the enabled usable sources.
func (e *Engine) usableLUIDs() []uint64 {
	var out []uint64
	for _, id := range e.enabledOrder() {
		if rt := e.rts[id]; rt != nil && rt.usable && rt.info.LUID != 0 {
			out = append(out, rt.info.LUID)
		}
	}
	return out
}

// blockLUIDs returns the interface LUIDs the IPv6 block covers (spec 6.10):
// every enabled source whose adapter was seen, usable or not. A source that
// lost its IPv4 default route or fell back to APIPA usually keeps its IPv6
// from router advertisements, and one that is not usable yet when
// interception starts may already have it; neither may carry IPv6 past the
// TUN. The rules of a source stay until it is disabled or removed, also while
// its adapter is absent, so they are in place the moment it comes back.
func (e *Engine) blockLUIDs() []uint64 {
	var out []uint64
	for _, id := range e.enabledOrder() {
		if rt := e.rts[id]; rt != nil && rt.seen && rt.info.LUID != 0 && !slices.Contains(out, rt.info.LUID) {
			out = append(out, rt.info.LUID)
		}
	}
	return out
}

// checkFlags re-reads Forwarding and WeakHostSend of every enabled present
// source (spec 7, pause "forwarding").
func (e *Engine) checkFlags() {
	e.fwdWho, e.fwdLink = "", ""
	for _, id := range e.enabledOrder() {
		rt := e.rts[id]
		if rt == nil || !rt.found || rt.info.LUID == 0 {
			continue
		}
		f, err := e.sys.interfaceFlags(rt.info.LUID)
		if err != nil {
			e.log.Debug("reading interface flags failed", "id", id, "err", err)
			continue
		}
		if f.Forwarding || f.WeakHostSend {
			// fwdLink decides the pause; fwdWho is only its detail text.
			e.fwdWho, e.fwdLink = rt.info.Alias, id
			if e.fwdWho == "" {
				e.fwdWho = string(id)
			}
			return
		}
	}
}

// checkOtherVPN looks for another interface owning the default path (spec 7,
// pause "other-vpn"). Without a usable source there is nothing to compare.
func (e *Engine) checkOtherVPN() {
	managed := e.usableLUIDs()
	if len(managed) == 0 {
		e.vpnWho = ""
		return
	}
	// A physical adapter the user did not select (say, a laptop's built-in
	// Wi-Fi with a better metric) is not another VPN, so it counts as managed
	// too. An eligible adapter is just one that is up with IPv4 and a default
	// route, which is exactly what a full-tunnel VPN has, so this holds only
	// for real hardware: Windows marks it HardwareInterface and its type is
	// Ethernet, Wi-Fi or WWAN. Virtual VPN miniports (AnyConnect,
	// GlobalProtect, FortiClient, Hyper-V) and RAS PPP connections are not,
	// so a full-tunnel VPN on them pauses fespeed. When the flag cannot be
	// read only the sources count, the literal rule of spec 7.
	for _, info := range e.infos {
		if info.LUID == 0 || info.Hidden || !physicalIfType(info.IfType) || slices.Contains(managed, info.LUID) {
			continue
		}
		if ok, _ := links.Eligible(info); !ok {
			continue
		}
		hw, err := e.sys.hardwareInterface(info.LUID)
		if err != nil {
			e.log.Debug("reading the hardware flag failed", "alias", info.Alias, "err", err)
			continue
		}
		if hw {
			managed = append(managed, info.LUID)
		}
	}
	var own uint64
	if e.ic != nil {
		own = e.ic.dev.LUID()
	}
	alias, found, err := e.sys.otherVPN(managed, own)
	if err != nil {
		e.log.Debug("route analysis failed", "err", err)
		return
	}
	if !found {
		e.vpnWho = ""
		return
	}
	if alias == "" {
		alias = "без имени"
	}
	if e.vpnWho != alias {
		e.log.Warn("another interface owns the default path", "alias", alias)
	}
	e.vpnWho = alias
}

// physicalIfType reports the interface types of physical network cards:
// Ethernet (6, also USB tethering), Wi-Fi (71) and WWAN (243, 244). PPP (23)
// and PPP multilink (108), the RAS VPN connections, are not among them.
func physicalIfType(t uint32) bool {
	switch t {
	case 6, 71, 243, 244:
		return true
	}
	return false
}

// sourceView resolves sources for the relay.
type sourceView struct{ e *Engine }

func (v sourceView) Link(id model.LinkID) (dialer.Link, bool) { return v.e.sourceLink(id) }

// sourceLink returns the dial parameters of a usable enabled source.
func (e *Engine) sourceLink(id model.LinkID) (dialer.Link, bool) {
	e.liveMu.RLock()
	defer e.liveMu.RUnlock()
	ls, ok := e.live[id]
	if !ok || !ls.usable {
		return dialer.Link{}, false
	}
	return ls.link, true
}

// healthView receives the relay's connect accounting (spec 6.4). The health
// machines are safe for concurrent use; a raised suspicion wakes the loop to
// run its burst.
//
// The loop hands the machines the receive time of the data path only once a
// tick. A busy link counts connect timeouts (its SYNs queue behind the
// traffic and a hedge on another link wins) while it keeps receiving, so
// both calls first pass the newest receive time: otherwise the "nothing
// received for 1 s" condition of the suspicion holds between ticks.
type healthView struct{ e *Engine }

func (h healthView) ConnectTimeout(id model.LinkID) {
	if m := h.e.machine(id); m != nil {
		h.feedRx(id, m)
		m.OnConnectTimeout(h.e.now())
		if m.WantBurst() {
			signal(h.e.kick)
		}
	}
}

func (h healthView) ConnectSuccess(id model.LinkID) {
	if m := h.e.machine(id); m != nil {
		h.feedRx(id, m)
		m.OnConnectSuccess(h.e.now())
	}
}

func (h healthView) feedRx(id model.LinkID, m *health.Machine) {
	if last := h.e.stats.LastRx(id); !last.IsZero() {
		m.OnRx(last)
	}
}

func (e *Engine) machine(id model.LinkID) *health.Machine {
	e.liveMu.RLock()
	defer e.liveMu.RUnlock()
	return e.live[id].m
}

// applyOverride implements the run mode options: override replaces the
// configured sources by the named adapters (alias, description or GUID; the
// first is primary unless primary names another), and primary alone moves the
// primary mark among the configured sources.
func applyOverride(cfg *config.Config, infos []model.LinkInfo, override []string, primary string) error {
	if len(override) > 0 {
		var srcs []model.SourceConfig
		for _, name := range override {
			id, fp, err := resolveName(name, infos, cfg.Sources)
			if err != nil {
				return err
			}
			if slices.ContainsFunc(srcs, func(s model.SourceConfig) bool { return s.GUID == id }) {
				continue
			}
			srcs = append(srcs, model.SourceConfig{GUID: id, Enabled: true, Fingerprint: fp})
		}
		if len(srcs) > model.MaxSources {
			return fmt.Errorf("engine: не больше %d источников", model.MaxSources)
		}
		cfg.Sources = srcs
		if primary == "" {
			cfg.Sources[0].Primary = true
		}
	}
	if primary == "" {
		cfg.Normalize()
		return nil
	}
	pid, _, err := resolveName(primary, infos, cfg.Sources)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(cfg.Sources, func(s model.SourceConfig) bool { return s.GUID == pid })
	if i < 0 {
		return fmt.Errorf("engine: основной источник %q не входит в список источников", primary)
	}
	for j := range cfg.Sources {
		cfg.Sources[j].Primary = j == i
	}
	cfg.Sources[i].Enabled = true
	cfg.Normalize()
	return nil
}

// resolveName maps an adapter alias, description or GUID to a GUID and the
// fingerprint to store. A GUID that is not present is accepted: the adapter
// may appear later.
func resolveName(name string, infos []model.LinkInfo, configured []model.SourceConfig) (model.LinkID, model.Fingerprint, error) {
	if id := model.NormalizeLinkID(strings.TrimSpace(name)); id != "" {
		for _, info := range infos {
			if model.NormalizeLinkID(string(info.ID)) == id {
				return id, info.Fingerprint, nil
			}
		}
		for _, s := range configured {
			if s.GUID == id {
				return id, s.Fingerprint, nil
			}
		}
		return id, model.Fingerprint{}, nil
	}
	name = strings.TrimSpace(name)
	for _, match := range []func(model.LinkInfo) bool{
		func(i model.LinkInfo) bool { return strings.EqualFold(i.Alias, name) },
		func(i model.LinkInfo) bool { return strings.EqualFold(i.Description, name) },
	} {
		for _, info := range infos {
			if match(info) {
				if id := model.NormalizeLinkID(string(info.ID)); id != "" {
					return id, info.Fingerprint, nil
				}
			}
		}
	}
	return "", model.Fingerprint{}, fmt.Errorf("engine: источник %q не найден", name)
}
