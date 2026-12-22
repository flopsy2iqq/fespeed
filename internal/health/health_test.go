package health

import (
	"sync"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

var t0 = time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)

func at(d time.Duration) time.Time { return t0.Add(d) }

const (
	none    = model.RoundNone
	ruOnly  = model.RoundRUOnly
	foreign = model.RoundForeignOnly
	both    = model.RoundBoth
)

// round feeds one probe round; RTTs follow the outcome (50 ms answers).
func round(m *Machine, now time.Time, o model.RoundOutcome) bool {
	ru, fr := time.Duration(-1), time.Duration(-1)
	if o.RUOK() {
		ru = 50 * time.Millisecond
	}
	if o.ForeignOK() {
		fr = 50 * time.Millisecond
	}
	return m.OnRound(now, o, ru, fr)
}

// upMachine returns a machine that left Probing for Up at t0.
func upMachine(t *testing.T) *Machine {
	t.Helper()
	m := NewMachine(t0)
	if !m.OnBurst(t0, []model.RoundOutcome{both, both, both}) {
		t.Fatalf("burst did not change state")
	}
	if m.State() != model.StateUp {
		t.Fatalf("state = %v, want up", m.State())
	}
	return m
}

// downMachine returns a machine that left Probing for Down at t0.
func downMachine(t *testing.T) *Machine {
	t.Helper()
	m := NewMachine(t0)
	m.OnBurst(t0, []model.RoundOutcome{none, none, none})
	if m.State() != model.StateDown {
		t.Fatalf("state = %v, want down", m.State())
	}
	return m
}

func TestNewMachine(t *testing.T) {
	m := NewMachine(t0)
	if m.State() != model.StateProbing {
		t.Fatalf("state = %v, want probing", m.State())
	}
	if !m.WantBurst() {
		t.Fatalf("WantBurst = false, want true")
	}
	if m.Suspect() {
		t.Fatalf("Suspect = true, want false")
	}
	if !m.LastRx().IsZero() {
		t.Fatalf("LastRx = %v, want zero", m.LastRx())
	}
	if m.RU() == nil || m.Foreign() == nil || m.RU() == m.Foreign() {
		t.Fatalf("RU and Foreign must be distinct stats")
	}
}

func TestProbingBurst(t *testing.T) {
	tests := []struct {
		name string
		outs []model.RoundOutcome
		want model.LinkState
	}{
		{"foreign answer", []model.RoundOutcome{none, none, foreign}, model.StateUp},
		{"both", []model.RoundOutcome{both, none, none}, model.StateUp},
		{"ru only", []model.RoundOutcome{ruOnly, none, ruOnly}, model.StateLimited},
		{"nothing", []model.RoundOutcome{none, none, none}, model.StateDown},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := NewMachine(t0)
			if !m.OnBurst(at(time.Second), tc.outs) {
				t.Fatalf("OnBurst changed = false")
			}
			if m.State() != tc.want {
				t.Fatalf("state = %v, want %v", m.State(), tc.want)
			}
			if m.WantBurst() {
				t.Fatalf("WantBurst after burst = true")
			}
		})
	}
}

func TestEmptyBurstIsIgnored(t *testing.T) {
	m := NewMachine(t0)
	if m.OnBurst(t0, nil) {
		t.Fatalf("empty burst changed state")
	}
	if m.State() != model.StateProbing || !m.WantBurst() {
		t.Fatalf("empty burst must keep Probing and WantBurst")
	}
}

func TestBurstOutsideProbingWithoutSuspicionIsIgnored(t *testing.T) {
	m := upMachine(t)
	if m.OnBurst(at(time.Second), []model.RoundOutcome{none, none, none}) {
		t.Fatalf("unsolicited burst changed state")
	}
	if m.State() != model.StateUp {
		t.Fatalf("state = %v, want up", m.State())
	}
}

func TestIdleLinkGoesDownWithin3s(t *testing.T) {
	m := upMachine(t)
	if round(m, at(1*time.Second), none) || round(m, at(2*time.Second), none) {
		t.Fatalf("down before three NONE rounds")
	}
	if !round(m, at(3*time.Second), none) {
		t.Fatalf("third NONE round without rx did not change state")
	}
	if m.State() != model.StateDown {
		t.Fatalf("state = %v, want down", m.State())
	}
}

func TestSaturatedLinkStaysUp(t *testing.T) {
	// RTT 1500 ms answers while data arrives every 500 ms: must stay Up.
	m := upMachine(t)
	for ms := 500; ms <= 60000; ms += 500 {
		now := at(time.Duration(ms) * time.Millisecond)
		m.OnRx(now)
		if ms%1000 == 0 {
			if m.OnRound(now, both, 1500*time.Millisecond, 1500*time.Millisecond) {
				t.Fatalf("state changed at %d ms", ms)
			}
		}
		if m.Tick(now) {
			t.Fatalf("tick changed state at %d ms", ms)
		}
	}
	if m.State() != model.StateUp {
		t.Fatalf("state = %v, want up", m.State())
	}
	if got := m.Foreign().SRTT(); got < 1400*time.Millisecond {
		t.Fatalf("foreign SRTT = %v, want about 1500ms", got)
	}
}

func TestSaturatedLinkWithLostProbesStaysUp(t *testing.T) {
	// Probes drown in the queue (NONE) but bytes keep arriving: passive liveness wins.
	m := upMachine(t)
	for ms := 500; ms <= 30000; ms += 500 {
		now := at(time.Duration(ms) * time.Millisecond)
		m.OnRx(now)
		if ms%1000 == 0 && round(m, now, none) {
			t.Fatalf("state changed at %d ms", ms)
		}
		if m.Tick(now) {
			t.Fatalf("tick changed state at %d ms", ms)
		}
	}
	if m.State() != model.StateUp {
		t.Fatalf("state = %v, want up", m.State())
	}
}

func TestJitterDoesNotCauseLimited(t *testing.T) {
	m := upMachine(t)
	m.OnHTTPS(at(500*time.Millisecond), true)
	for i := 1; i <= 120; i++ {
		rtt := 750 * time.Millisecond
		if i%2 == 0 {
			rtt = 900 * time.Millisecond
		}
		if m.OnRound(at(time.Duration(i)*time.Second), both, rtt, rtt) {
			t.Fatalf("state changed at round %d", i)
		}
	}
	if m.State() != model.StateUp {
		t.Fatalf("state = %v, want up", m.State())
	}
	if j := m.Foreign().Jitter(); j <= 0 {
		t.Fatalf("jitter = %v, want > 0", j)
	}
	if s := m.Foreign().SRTT(); s < 750*time.Millisecond || s > 900*time.Millisecond {
		t.Fatalf("SRTT = %v, want within 750..900ms", s)
	}
}

func TestRule2RxDelaysDownUntilTick(t *testing.T) {
	m := upMachine(t)
	m.OnRx(at(3 * time.Second))
	round(m, at(1*time.Second), none)
	round(m, at(2*time.Second), none)
	if round(m, at(3*time.Second), none) {
		t.Fatalf("down although rx just arrived")
	}
	if m.Tick(at(5900 * time.Millisecond)) {
		t.Fatalf("down before 3 s without rx")
	}
	if !m.Tick(at(6 * time.Second)) {
		t.Fatalf("tick did not apply rule 2")
	}
	if m.State() != model.StateDown {
		t.Fatalf("state = %v, want down", m.State())
	}
}

func TestRule2NeedsThreeRounds(t *testing.T) {
	m := upMachine(t)
	round(m, at(1*time.Second), none)
	round(m, at(2*time.Second), none)
	if m.Tick(at(10 * time.Second)) {
		t.Fatalf("down with only two NONE rounds")
	}
	round(m, at(3*time.Second), ruOnly)
	round(m, at(4*time.Second), none)
	if round(m, at(5*time.Second), none) {
		t.Fatalf("down although the last three rounds include an answer")
	}
}

func TestRule4UpToLimited(t *testing.T) {
	tests := []struct {
		name   string
		https  *bool
		rounds []model.RoundOutcome
		want   model.LinkState
	}{
		{"foreign blocked", ptr(false), []model.RoundOutcome{ruOnly, ruOnly, ruOnly}, model.StateLimited},
		{"one ru answer is enough", ptr(false), []model.RoundOutcome{none, ruOnly, none}, model.StateLimited},
		{"https ok keeps up", ptr(true), []model.RoundOutcome{ruOnly, ruOnly, ruOnly}, model.StateUp},
		{"no https result keeps up", nil, []model.RoundOutcome{ruOnly, ruOnly, ruOnly}, model.StateUp},
		{"a foreign answer keeps up", ptr(false), []model.RoundOutcome{ruOnly, both, ruOnly}, model.StateUp},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := upMachine(t)
			// Keep passive liveness so rule 2 never interferes.
			m.OnRx(at(500 * time.Millisecond))
			if tc.https != nil {
				m.OnHTTPS(at(500*time.Millisecond), *tc.https)
			}
			for i, o := range tc.rounds {
				now := at(time.Duration(i+1) * time.Second)
				m.OnRx(now)
				round(m, now, o)
			}
			if m.State() != tc.want {
				t.Fatalf("state = %v, want %v", m.State(), tc.want)
			}
		})
	}
}

func ptr(b bool) *bool { return &b }

func TestRule5DownToLimited(t *testing.T) {
	m := downMachine(t)
	round(m, at(1*time.Second), ruOnly)
	if round(m, at(2*time.Second), ruOnly) {
		t.Fatalf("limited after two rounds")
	}
	if !round(m, at(3*time.Second), ruOnly) {
		t.Fatalf("third RU-only round did not change state")
	}
	if m.State() != model.StateLimited {
		t.Fatalf("state = %v, want limited", m.State())
	}
}

func TestRule5NeedsConsecutiveRURounds(t *testing.T) {
	m := downMachine(t)
	round(m, at(1*time.Second), ruOnly)
	round(m, at(2*time.Second), none)
	round(m, at(3*time.Second), ruOnly)
	if m.State() != model.StateDown {
		t.Fatalf("state = %v, want down", m.State())
	}
}

func TestRule6ToUp(t *testing.T) {
	for _, from := range []string{"down", "limited"} {
		t.Run(from, func(t *testing.T) {
			m := downMachine(t)
			start := 0
			if from == "limited" {
				for i := 1; i <= 3; i++ {
					round(m, at(time.Duration(i)*time.Second), ruOnly)
				}
				if m.State() != model.StateLimited {
					t.Fatalf("setup: state = %v, want limited", m.State())
				}
				start = 3
			}
			for i := 1; i <= 4; i++ {
				if round(m, at(time.Duration(start+i)*time.Second), foreign) {
					t.Fatalf("up after %d successful rounds", i)
				}
			}
			if !round(m, at(time.Duration(start+5)*time.Second), both) {
				t.Fatalf("fifth successful round did not change state")
			}
			if m.State() != model.StateUp {
				t.Fatalf("state = %v, want up", m.State())
			}
		})
	}
}

func TestHoldDownSequence(t *testing.T) {
	m := upMachine(t)
	want := []time.Duration{0, 5, 10, 20, 40, 60, 60}
	entry := t0
	for i, w := range want {
		entry = entry.Add(time.Minute)
		if !m.OnOSDown(entry) {
			t.Fatalf("entry %d: OnOSDown did not change state", i)
		}
		if got := m.HoldDownUntil().Sub(entry); got != w*time.Second {
			t.Fatalf("entry %d: hold-down = %v, want %v", i, got, w*time.Second)
		}
		m.OnOSUp(entry.Add(time.Second))
		m.OnBurst(entry.Add(2*time.Second), []model.RoundOutcome{both})
		if m.State() != model.StateUp {
			t.Fatalf("entry %d: Probing burst must ignore hold-down, state = %v", i, m.State())
		}
	}
	// A Down more than 5 minutes after the previous one resets the level.
	entry = entry.Add(5*time.Minute + time.Second)
	m.OnOSDown(entry)
	if got := m.HoldDownUntil().Sub(entry); got != 0 {
		t.Fatalf("hold-down after a quiet period = %v, want 0", got)
	}
}

func TestHoldDownDelaysRule6(t *testing.T) {
	m := upMachine(t)
	// First Down at t0+1s (level 0), second at t0+20s (level 1: 5 s), third at t0+40s (level 2: 10 s).
	m.OnOSDown(at(1 * time.Second))
	m.OnOSUp(at(2 * time.Second))
	m.OnBurst(at(3*time.Second), []model.RoundOutcome{both})
	m.OnOSDown(at(20 * time.Second))
	m.OnOSUp(at(21 * time.Second))
	m.OnBurst(at(22*time.Second), []model.RoundOutcome{both})
	m.OnOSDown(at(40 * time.Second))
	m.OnOSUp(at(41 * time.Second))
	m.OnBurst(at(42*time.Second), []model.RoundOutcome{none})
	if m.State() != model.StateDown {
		t.Fatalf("state = %v, want down", m.State())
	}
	// The burst Down at 42 s is the fourth entry within 5 min: level 3, 20 s.
	if got, want := m.HoldDownUntil(), at(62*time.Second); !got.Equal(want) {
		t.Fatalf("HoldDownUntil = %v, want %v", got, want)
	}
	for s := 43; s < 62; s++ {
		if round(m, at(time.Duration(s)*time.Second), both) {
			t.Fatalf("up during hold-down at %d s", s)
		}
	}
	if !round(m, at(62*time.Second), both) || m.State() != model.StateUp {
		t.Fatalf("not up when hold-down expired, state = %v", m.State())
	}
}

func TestHoldDownAfterRepeatedRule2Down(t *testing.T) {
	m := upMachine(t)
	for s := 1; s <= 3; s++ {
		round(m, at(time.Duration(s)*time.Second), none)
	}
	if m.State() != model.StateDown || !m.HoldDownUntil().Equal(at(3*time.Second)) {
		t.Fatalf("first Down: state=%v HoldDownUntil=%v, want down at 3 s with no hold-down", m.State(), m.HoldDownUntil())
	}
	for s := 4; s <= 8; s++ {
		round(m, at(time.Duration(s)*time.Second), both)
	}
	if m.State() != model.StateUp {
		t.Fatalf("state = %v, want up after 5 successful rounds", m.State())
	}
	for s := 9; s <= 11; s++ {
		round(m, at(time.Duration(s)*time.Second), none)
	}
	// Second Down within 5 min: level 1, 5 s.
	if m.State() != model.StateDown || !m.HoldDownUntil().Equal(at(16*time.Second)) {
		t.Fatalf("second Down: state=%v HoldDownUntil=%v, want down until 16 s", m.State(), m.HoldDownUntil())
	}
	// Five successful rounds fed every 500 ms complete before the hold-down ends.
	for ms := 11500; ms < 16000; ms += 500 {
		if round(m, at(time.Duration(ms)*time.Millisecond), both) {
			t.Fatalf("up during hold-down at %d ms", ms)
		}
	}
	if !round(m, at(16*time.Second), both) || m.State() != model.StateUp {
		t.Fatalf("state = %v when the hold-down expired, want up", m.State())
	}
}

func TestSuspicion(t *testing.T) {
	tests := []struct {
		name  string
		burst []model.RoundOutcome
		want  model.LinkState
	}{
		{"all none goes down", []model.RoundOutcome{none, none, none}, model.StateDown},
		{"no foreign goes limited", []model.RoundOutcome{ruOnly, none, none}, model.StateLimited},
		{"foreign answer keeps up", []model.RoundOutcome{none, foreign, none}, model.StateUp},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := upMachine(t)
			m.OnConnectTimeout(at(10 * time.Second))
			m.OnConnectTimeout(at(11 * time.Second))
			if m.Suspect() {
				t.Fatalf("suspect after two failures")
			}
			m.OnConnectTimeout(at(12 * time.Second))
			if !m.Suspect() || !m.WantBurst() {
				t.Fatalf("Suspect=%v WantBurst=%v after three failures, want true", m.Suspect(), m.WantBurst())
			}
			m.OnBurst(at(13*time.Second), tc.burst)
			if m.State() != tc.want {
				t.Fatalf("state = %v, want %v", m.State(), tc.want)
			}
			if m.Suspect() || m.WantBurst() {
				t.Fatalf("suspicion not cleared by burst")
			}
		})
	}
}

func TestSuspicionBurstVetoedByRx(t *testing.T) {
	// A busy link: bytes arrive every 200 ms, the engine reports them with
	// OnRx right before each OnConnectTimeout, and the burst probes drown in
	// the queue (all RoundNone). Passive liveness keeps the link Up.
	m := upMachine(t)
	fails := map[int]bool{10000: true, 11000: true, 12000: true}
	for ms := 200; ms <= 15000; ms += 200 {
		now := at(time.Duration(ms) * time.Millisecond)
		m.OnRx(now)
		if fails[ms] {
			m.OnConnectTimeout(now)
		}
		if m.Tick(now) {
			t.Fatalf("tick changed state at %d ms", ms)
		}
	}
	if m.Suspect() {
		t.Fatalf("a link receiving every 200 ms became suspect")
	}
	if m.OnBurst(at(15*time.Second), []model.RoundOutcome{none, none, none}) || m.State() != model.StateUp {
		t.Fatalf("state = %v, want up", m.State())
	}
}

func TestSuspicionBurstVetoedByRxDuringBurst(t *testing.T) {
	// The queue stalls rx for 1.2 s while hedges time out, so the link turns
	// suspect; bytes arrive again while the burst runs. A burst verdict of
	// Down or Limited must not override what passive liveness just saw.
	for _, burst := range [][]model.RoundOutcome{
		{none, none, none},
		{ruOnly, none, none},
	} {
		m := upMachine(t)
		for ms := 200; ms <= 10800; ms += 200 {
			m.OnRx(at(time.Duration(ms) * time.Millisecond))
		}
		m.OnConnectTimeout(at(10500 * time.Millisecond))
		m.OnConnectTimeout(at(11200 * time.Millisecond))
		m.OnConnectTimeout(at(12000 * time.Millisecond))
		if !m.Suspect() {
			t.Fatalf("setup: not suspect after 1.2 s without rx")
		}
		for ms := 12200; ms <= 14800; ms += 200 {
			m.OnRx(at(time.Duration(ms) * time.Millisecond))
		}
		if m.OnBurst(at(15*time.Second), burst) || m.State() != model.StateUp {
			t.Fatalf("burst %v: state = %v, want up", burst, m.State())
		}
		if m.Suspect() || m.WantBurst() {
			t.Fatalf("burst %v: suspicion not cleared", burst)
		}
	}
}

func TestSuspicionBurstIdleLinkGoesDown(t *testing.T) {
	// The same timeouts and burst on a link that receives nothing: Down.
	m := upMachine(t)
	for _, ms := range []int{10000, 11000, 12000} {
		m.OnConnectTimeout(at(time.Duration(ms) * time.Millisecond))
	}
	if !m.Suspect() {
		t.Fatalf("setup: idle link not suspect")
	}
	if !m.OnBurst(at(15*time.Second), []model.RoundOutcome{none, none, none}) || m.State() != model.StateDown {
		t.Fatalf("state = %v, want down", m.State())
	}
}

func TestSuspicionBurstStaleRxGoesDown(t *testing.T) {
	// Rx stopped more than 3 s before the burst verdict: no veto.
	m := upMachine(t)
	m.OnRx(at(10 * time.Second))
	for _, ms := range []int{11000, 11500, 12000} {
		m.OnConnectTimeout(at(time.Duration(ms) * time.Millisecond))
	}
	if !m.Suspect() {
		t.Fatalf("setup: not suspect")
	}
	if !m.OnBurst(at(13*time.Second), []model.RoundOutcome{ruOnly, none, none}) || m.State() != model.StateLimited {
		t.Fatalf("state = %v, want limited (rx 3 s old does not veto)", m.State())
	}
}

func TestConnectTimeoutUsesNewestRx(t *testing.T) {
	// The engine learns rx once per tick, so its own record may be stale; it
	// passes the newest rx time with OnRx right before OnConnectTimeout. Even
	// an rx time a little after the timeout's own time counts.
	m := upMachine(t)
	m.OnRx(at(9 * time.Second)) // the engine's stale view
	for _, ms := range []int{10000, 11000, 12000} {
		now := at(time.Duration(ms) * time.Millisecond)
		m.OnRx(now.Add(-300 * time.Millisecond)) // newest rx from stats
		m.OnConnectTimeout(now)
	}
	m.OnRx(at(12100 * time.Millisecond))
	m.OnConnectTimeout(at(12050 * time.Millisecond))
	if m.Suspect() {
		t.Fatalf("suspect although rx arrived within 1 s of every timeout")
	}
	// An older rx time passed later does not move LastRx back.
	m.OnRx(at(5 * time.Second))
	if got := m.LastRx(); !got.Equal(at(12100 * time.Millisecond)) {
		t.Fatalf("LastRx = %v, want %v", got, at(12100*time.Millisecond))
	}
}

func TestSuspicionVerdictNeedsFreshRounds(t *testing.T) {
	// Successful rounds recorded before a suspicion burst must not undo its
	// verdict: rule 6 needs five successful rounds after the burst.
	tests := []struct {
		name  string
		burst []model.RoundOutcome
		want  model.LinkState
	}{
		{"down", []model.RoundOutcome{none, none, none}, model.StateDown},
		{"limited", []model.RoundOutcome{ruOnly, ruOnly, none}, model.StateLimited},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := upMachine(t)
			for i := 1; i <= 5; i++ {
				round(m, at(time.Duration(i)*time.Second), both)
			}
			for s := 10; s <= 12; s++ {
				m.OnConnectTimeout(at(time.Duration(s) * time.Second))
			}
			if !m.Suspect() {
				t.Fatalf("setup: not suspect")
			}
			if !m.OnBurst(at(13*time.Second), tc.burst) || m.State() != tc.want {
				t.Fatalf("burst: state = %v, want %v", m.State(), tc.want)
			}
			for i := 1; i <= 4; i++ {
				if round(m, at(time.Duration(13+i)*time.Second), both) {
					t.Fatalf("state changed to %v after %d fresh successful rounds", m.State(), i)
				}
			}
			if !round(m, at(18*time.Second), both) || m.State() != model.StateUp {
				t.Fatalf("state = %v after 5 fresh successful rounds, want up", m.State())
			}
		})
	}
}

func TestProbingVerdictNeedsFreshRounds(t *testing.T) {
	// Rounds that ran while Probing must not count towards rule 4 after the
	// burst moved the link Up.
	m := NewMachine(t0)
	m.OnHTTPS(t0, false)
	for i := 1; i <= 3; i++ {
		now := at(time.Duration(i) * time.Second)
		m.OnRx(now)
		round(m, now, ruOnly)
	}
	if !m.OnBurst(at(3500*time.Millisecond), []model.RoundOutcome{both}) || m.State() != model.StateUp {
		t.Fatalf("burst: state = %v, want up", m.State())
	}
	m.OnRx(at(4 * time.Second))
	if round(m, at(4*time.Second), ruOnly) {
		t.Fatalf("one RU-only round after the burst moved the link to %v", m.State())
	}
}

func TestNoSuspicion(t *testing.T) {
	tests := []struct {
		name  string
		setup func(m *Machine)
		fails []time.Duration
	}{
		{"connect success within 5 s", func(m *Machine) { m.OnConnectSuccess(at(8 * time.Second)) }, []time.Duration{10, 11, 12}},
		{"rx within 1 s", func(m *Machine) { m.OnRx(at(11500 * time.Millisecond)) }, []time.Duration{10, 11, 12}},
		{"failures spread over more than 5 s", func(*Machine) {}, []time.Duration{10, 13, 16}},
		{"two failures", func(*Machine) {}, []time.Duration{10, 12}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := upMachine(t)
			tc.setup(m)
			for _, s := range tc.fails {
				m.OnConnectTimeout(at(s * time.Second))
			}
			if m.Suspect() {
				t.Fatalf("suspect, want not")
			}
		})
	}
}

func TestSuspicionOnlyForCandidates(t *testing.T) {
	m := downMachine(t)
	for s := 10; s <= 12; s++ {
		m.OnConnectTimeout(at(time.Duration(s) * time.Second))
	}
	if m.Suspect() {
		t.Fatalf("a Down link must not become suspect")
	}
}

func TestOSDownUp(t *testing.T) {
	m := upMachine(t)
	for i := 1; i <= 4; i++ {
		round(m, at(time.Duration(i)*time.Second), both)
	}
	if !m.OnOSDown(at(5 * time.Second)) {
		t.Fatalf("OnOSDown changed = false")
	}
	if m.State() != model.StateDown {
		t.Fatalf("state = %v, want down", m.State())
	}
	if m.OnOSDown(at(5500 * time.Millisecond)) {
		t.Fatalf("second OnOSDown reported a change")
	}
	// While Windows reports the adapter down, probe rounds cannot revive it.
	for i := 6; i <= 12; i++ {
		round(m, at(time.Duration(i)*time.Second), both)
	}
	if m.State() != model.StateDown {
		t.Fatalf("state = %v while OS down, want down", m.State())
	}
	if !m.OnOSUp(at(13 * time.Second)) {
		t.Fatalf("OnOSUp changed = false")
	}
	if m.State() != model.StateProbing || !m.WantBurst() {
		t.Fatalf("after OnOSUp state=%v WantBurst=%v, want probing/true", m.State(), m.WantBurst())
	}
	m.OnBurst(at(14*time.Second), []model.RoundOutcome{both})
	if m.State() != model.StateUp {
		t.Fatalf("state = %v, want up", m.State())
	}
}

func TestOSDownClearsRounds(t *testing.T) {
	m := upMachine(t)
	round(m, at(1*time.Second), none)
	round(m, at(2*time.Second), none)
	m.OnOSDown(at(3 * time.Second))
	m.OnOSUp(at(4 * time.Second))
	m.OnBurst(at(5*time.Second), []model.RoundOutcome{both})
	// One more NONE round must not complete a stale three-round streak.
	if round(m, at(10*time.Second), none) {
		t.Fatalf("rounds before OnOSDown were not cleared")
	}
}

func TestConnectSuccessCountsAsRx(t *testing.T) {
	m := upMachine(t)
	m.OnConnectSuccess(at(2 * time.Second))
	if got := m.LastRx(); !got.Equal(at(2 * time.Second)) {
		t.Fatalf("LastRx = %v, want %v", got, at(2*time.Second))
	}
	round(m, at(1*time.Second), none)
	round(m, at(2*time.Second), none)
	if round(m, at(3*time.Second), none) {
		t.Fatalf("down although a connection just succeeded")
	}
}

func TestOnRoundFeedsStats(t *testing.T) {
	m := upMachine(t)
	m.OnRound(at(1*time.Second), ruOnly, 30*time.Millisecond, -1)
	m.OnRound(at(2*time.Second), both, 40*time.Millisecond, 120*time.Millisecond)
	if got := m.RU().Samples(); got != 2 {
		t.Fatalf("RU samples = %d, want 2", got)
	}
	if got := m.Foreign().Samples(); got != 1 {
		t.Fatalf("foreign samples = %d, want 1", got)
	}
	if got := m.Foreign().MinRTT(); got != 120*time.Millisecond {
		t.Fatalf("foreign MinRTT = %v, want 120ms", got)
	}
	if got := m.RU().MinRTT(); got != 30*time.Millisecond {
		t.Fatalf("RU MinRTT = %v, want 30ms", got)
	}
}

func TestMachineConcurrent(t *testing.T) {
	m := upMachine(t)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				now := at(time.Duration(i) * time.Second)
				switch g % 4 {
				case 0:
					m.OnRx(now)
				case 1:
					round(m, now, both)
				case 2:
					m.Tick(now)
				case 3:
					_ = m.State()
					_ = m.Suspect()
					_ = m.WantBurst()
					_ = m.Foreign().SRTT()
				}
			}
		}(g)
	}
	wg.Wait()
}
