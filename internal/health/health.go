// Package health implements the per-source state machine of spec 6.7: probe
// rounds, passive liveness, suspicion after failed connects, hold-down against
// flapping, and RTT statistics per target class. It is pure logic: every
// method takes the current time, nothing here reads the clock or the network.
package health

import (
	"sync"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

const (
	// roundHistory is the number of recent rounds kept (rule 6 needs 5).
	roundHistory = 5
	// downRounds is the NONE streak of rule 2, and the streak length of rules 4 and 5.
	downRounds = 3
	// upRounds is the successful streak of rule 6.
	upRounds = 5
	// noRxForDown is the passive-liveness silence of rule 2.
	noRxForDown = 3 * time.Second

	// Suspicion (rule 3, spec 6.4 accounting).
	suspectWindow    = 5 * time.Second
	suspectFailures  = 3
	suspectNoRxFor   = time.Second
	maxFailureMemory = 16
	// rxVetoesBurst: rx seen this recently overrides a Down or Limited
	// verdict of the suspicion burst. On a saturated link the burst probes
	// queue behind the traffic and time out although the link delivers.
	rxVetoesBurst = 3 * time.Second

	// holdDownMemory: a Down entry within this time of the previous one raises the level.
	holdDownMemory = 5 * time.Minute
)

// holdDownSteps are the hold-down durations by level; the last one is the cap.
var holdDownSteps = [...]time.Duration{
	0,
	5 * time.Second,
	10 * time.Second,
	20 * time.Second,
	40 * time.Second,
	60 * time.Second,
}

// Machine is the health state machine of one source. All methods are safe for
// concurrent use. The changed results report whether State() changed.
type Machine struct {
	mu sync.Mutex

	state     model.LinkState
	burstDone bool // the Probing burst has been applied
	suspect   bool
	osDown    bool // Windows reports the adapter gone or without IPv4

	rounds  [roundHistory]model.RoundOutcome // rounds[0] is the oldest kept
	nRounds int

	httpsKnown bool
	httpsOK    bool

	lastRx          time.Time
	lastConnectOK   time.Time
	connectFailures []time.Time

	holdLevel     int
	lastDownEntry time.Time
	holdDownUntil time.Time

	ru, foreign RTTStats
}

// NewMachine returns a machine in StateProbing that wants its initial burst.
func NewMachine(now time.Time) *Machine {
	_ = now // the initial state does not depend on the time
	return &Machine{state: model.StateProbing}
}

// State returns the current state.
func (m *Machine) State() model.LinkState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

// Suspect reports whether suspicion (rule 3) is waiting for its burst.
func (m *Machine) Suspect() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.suspect
}

// WantBurst reports whether the caller should run a burst of 3 probes and
// pass the outcomes to OnBurst: in Probing before its burst, or while suspect.
// The caller must not start a second burst while one is running.
func (m *Machine) WantBurst() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.wantBurstLocked()
}

func (m *Machine) wantBurstLocked() bool {
	return (m.state == model.StateProbing && !m.burstDone) || m.suspect
}

// OnBurst applies the outcomes of a burst. In Probing (rule 7, no hold-down):
// Up if any foreign target answered, else Limited if any Russian target
// answered, else Down. When suspect (rule 3): Down if every probe got no
// answer, Limited if no foreign target answered, else the state is kept; the
// state is kept as well when rx was seen within the last 3 s (passive
// liveness vetoes the burst), and the suspicion is cleared either way. A
// link that really died stops receiving, so rule 2 still takes it Down
// within a few seconds. When the burst changes the state, the round
// history is cleared, so the rules that follow count fresh rounds only. An
// empty outs carries no information and is ignored; a burst nobody asked for
// is ignored too.
func (m *Machine) OnBurst(now time.Time, outs []model.RoundOutcome) (changed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(outs) == 0 || !m.wantBurstLocked() {
		return false
	}
	anyForeign, anyRU, allNone := false, false, true
	for _, o := range outs {
		anyForeign = anyForeign || o.ForeignOK()
		anyRU = anyRU || o.RUOK()
		allNone = allNone && o == model.RoundNone
	}
	prev := m.state
	if m.state == model.StateProbing && !m.burstDone {
		m.burstDone = true
		switch {
		case anyForeign:
			m.state = model.StateUp
		case anyRU:
			m.state = model.StateLimited
		default:
			m.enterDownLocked(now)
		}
	}
	if m.suspect {
		m.suspect = false
		alive := !m.lastRx.IsZero() && now.Sub(m.lastRx) < rxVetoesBurst
		switch {
		case alive:
			// Passive liveness vetoes the verdict: the state is kept.
		case allNone:
			m.enterDownLocked(now)
		case !anyForeign:
			m.state = model.StateLimited
		}
	}
	if m.state == prev {
		return false
	}
	// The burst is the newest verdict: rounds recorded before it must not
	// count towards the streaks of rules 4, 5 and 6 (otherwise four earlier
	// successful rounds plus one new one would undo a Down at once).
	m.clearRoundsLocked()
	return true
}

// OnRound records a 1 s probe round. ruRTT or foreignRTT < 0 means that target
// gave no answer; answers feed RU() and Foreign(), missing answers count as
// losses. Rules 2, 4, 5 and 6 of spec 6.7 are then evaluated in that order.
func (m *Machine) OnRound(now time.Time, o model.RoundOutcome, ruRTT, foreignRTT time.Duration) (changed bool) {
	feed(&m.ru, now, ruRTT)
	feed(&m.foreign, now, foreignRTT)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.nRounds == roundHistory {
		copy(m.rounds[:], m.rounds[1:])
		m.nRounds--
	}
	m.rounds[m.nRounds] = o
	m.nRounds++
	return m.evaluateLocked(now)
}

func feed(r *RTTStats, now time.Time, rtt time.Duration) {
	if rtt < 0 {
		r.AddLoss()
		r.expire(now)
		return
	}
	r.addAt(now, rtt)
}

// evaluateLocked applies rules 2, 4, 5, 6; the first match wins.
func (m *Machine) evaluateLocked(now time.Time) bool {
	if m.osDown {
		return false
	}
	prev := m.state
	switch {
	case m.rule2Locked(now):
		m.enterDownLocked(now)
	case m.state == model.StateUp && m.rule4Locked():
		m.state = model.StateLimited
	case m.state == model.StateDown && m.rule5Locked():
		m.state = model.StateLimited
	case (m.state == model.StateDown || m.state == model.StateLimited) && m.rule6Locked(now):
		m.state = model.StateUp
	}
	return m.state != prev
}

// last returns the n most recent rounds, or nil when fewer were recorded.
func (m *Machine) last(n int) []model.RoundOutcome {
	if m.nRounds < n {
		return nil
	}
	return m.rounds[m.nRounds-n : m.nRounds]
}

// rule2Locked: the last 3 rounds got no answer at all and nothing was
// received for 3 s.
func (m *Machine) rule2Locked(now time.Time) bool {
	if m.state == model.StateDown {
		return false
	}
	rs := m.last(downRounds)
	if rs == nil {
		return false
	}
	for _, o := range rs {
		if o != model.RoundNone {
			return false
		}
	}
	return m.lastRx.IsZero() || now.Sub(m.lastRx) >= noRxForDown
}

// rule4Locked: the last 3 rounds had no foreign answer, at least one Russian
// answer, and the last HTTPS check failed.
func (m *Machine) rule4Locked() bool {
	rs := m.last(downRounds)
	if rs == nil || !m.httpsKnown || m.httpsOK {
		return false
	}
	anyRU := false
	for _, o := range rs {
		if o.ForeignOK() {
			return false
		}
		anyRU = anyRU || o.RUOK()
	}
	return anyRU
}

// rule5Locked: Russian answers without a foreign one in each of the last 3 rounds.
func (m *Machine) rule5Locked() bool {
	rs := m.last(downRounds)
	if rs == nil {
		return false
	}
	for _, o := range rs {
		if o != model.RoundRUOnly {
			return false
		}
	}
	return true
}

// rule6Locked: the last 5 rounds were successful and the hold-down expired.
func (m *Machine) rule6Locked(now time.Time) bool {
	rs := m.last(upRounds)
	if rs == nil {
		return false
	}
	for _, o := range rs {
		if !o.ForeignOK() {
			return false
		}
	}
	return !now.Before(m.holdDownUntil)
}

// enterDownLocked switches to Down and computes the hold-down. Calling it
// while already Down does nothing.
func (m *Machine) enterDownLocked(now time.Time) {
	if m.state == model.StateDown {
		return
	}
	if !m.lastDownEntry.IsZero() && now.Sub(m.lastDownEntry) <= holdDownMemory {
		if m.holdLevel < len(holdDownSteps)-1 {
			m.holdLevel++
		}
	} else {
		m.holdLevel = 0
	}
	m.lastDownEntry = now
	m.holdDownUntil = now.Add(holdDownSteps[m.holdLevel])
	m.state = model.StateDown
	m.suspect = false
}

// OnHTTPS remembers the result of the latest HTTPS check for rule 4. It does
// not evaluate the rules by itself; the next round does.
func (m *Machine) OnHTTPS(now time.Time, foreignOK bool) {
	_ = now
	m.mu.Lock()
	defer m.mu.Unlock()
	m.httpsKnown = true
	m.httpsOK = foreignOK
}

// OnRx records that bytes were received on this link (passive liveness).
func (m *Machine) OnRx(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.touchRxLocked(now)
}

func (m *Machine) touchRxLocked(now time.Time) {
	if now.After(m.lastRx) {
		m.lastRx = now
	}
}

// OnConnectSuccess records a real connection that opened through the link; it
// counts like OnRx.
func (m *Machine) OnConnectSuccess(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.touchRxLocked(now)
	if now.After(m.lastConnectOK) {
		m.lastConnectOK = now
	}
}

// OnConnectTimeout counts one connect failure (spec 6.4 decides which
// failures count; that accounting is done by the caller). The link becomes
// suspect when it is Up or Limited, at least 3 counted failures fell within
// 5 s, no connect succeeded within 5 s and nothing was received for >= 1 s.
// The rx check uses the newest time passed to OnRx or OnConnectSuccess, even
// one a little after now, so a caller that learns rx only periodically should
// call OnRx with the latest rx time right before OnConnectTimeout.
func (m *Machine) OnConnectTimeout(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()

	kept := m.connectFailures[:0]
	for _, t := range m.connectFailures {
		if now.Sub(t) <= suspectWindow {
			kept = append(kept, t)
		}
	}
	m.connectFailures = append(kept, now)
	if len(m.connectFailures) > maxFailureMemory {
		m.connectFailures = m.connectFailures[len(m.connectFailures)-maxFailureMemory:]
	}

	if m.suspect || m.osDown {
		return
	}
	if m.state != model.StateUp && m.state != model.StateLimited {
		return
	}
	if len(m.connectFailures) < suspectFailures {
		return
	}
	if !m.lastConnectOK.IsZero() && now.Sub(m.lastConnectOK) <= suspectWindow {
		return
	}
	if !m.lastRx.IsZero() && now.Sub(m.lastRx) < suspectNoRxFor {
		return
	}
	m.suspect = true
	// The failures that raised this suspicion are spent; new ones must
	// accumulate again before the next burst.
	m.connectFailures = m.connectFailures[:0]
}

// OnOSDown applies rule 1: Windows reports the adapter gone, disconnected or
// without IPv4. The link goes Down at once, the round history is cleared, and
// rounds cannot revive it until OnOSUp.
func (m *Machine) OnOSDown(now time.Time) (changed bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prev := m.state
	m.osDown = true
	m.clearRoundsLocked()
	m.enterDownLocked(now)
	return m.state != prev
}

// OnOSUp puts the link back into Probing and asks for a burst (rule 7). The
// caller uses it when the adapter (re)appears or its address changes, not on
// every route notification: Probing links are not candidates.
func (m *Machine) OnOSUp(now time.Time) (changed bool) {
	_ = now
	m.mu.Lock()
	defer m.mu.Unlock()
	prev := m.state
	m.osDown = false
	m.clearRoundsLocked()
	m.state = model.StateProbing
	m.burstDone = false
	m.suspect = false
	m.connectFailures = m.connectFailures[:0]
	return m.state != prev
}

func (m *Machine) clearRoundsLocked() {
	m.rounds = [roundHistory]model.RoundOutcome{}
	m.nRounds = 0
}

// Tick re-evaluates the time-based rule 2 (no rx for 3 s after 3 NONE rounds).
func (m *Machine) Tick(now time.Time) (changed bool) {
	m.ru.expire(now)
	m.foreign.expire(now)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.osDown || !m.rule2Locked(now) {
		return false
	}
	m.enterDownLocked(now)
	return true
}

// RU returns the statistics of the Russian targets.
func (m *Machine) RU() *RTTStats { return &m.ru }

// Foreign returns the statistics of the foreign targets.
func (m *Machine) Foreign() *RTTStats { return &m.foreign }

// HoldDownUntil returns the time before which rule 6 cannot bring the link Up.
func (m *Machine) HoldDownUntil() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.holdDownUntil
}

// LastRx returns the latest passive-liveness time (OnRx or OnConnectSuccess),
// zero when there was none.
func (m *Machine) LastRx() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastRx
}
