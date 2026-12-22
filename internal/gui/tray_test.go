package gui

import (
	"strings"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

var running = ServiceStatus{State: StateRunning}

func snapPtr(s model.Snapshot) *model.Snapshot { return &s }

func TestTrayLevel(t *testing.T) {
	paused := testSnapshot(model.StateUp, model.StateUp)
	paused.Power = model.PowerState{Wanted: true, Active: false, Reason: model.PauseOtherVPN}
	off := testSnapshot(model.StateUp, model.StateUp)
	off.Power = model.PowerState{Wanted: false, Reason: model.PauseOff}
	disabled := testSnapshot(model.StateUp, model.StateUp)
	disabled.Links[1].Enabled = false
	missing := testSnapshot(model.StateUp, model.StateUp)
	missing.Links[1].Present = false

	cases := []struct {
		name string
		st   ServiceStatus
		snap *model.Snapshot
		want trayLevel
	}{
		{"two up", running, snapPtr(testSnapshot(model.StateUp, model.StateUp)), trayOK},
		{"three up", running, snapPtr(testSnapshot(model.StateUp, model.StateUp, model.StateUp)), trayOK},
		{"one up of two", running, snapPtr(testSnapshot(model.StateUp, model.StateDown)), trayPartial},
		{"single source up", running, snapPtr(testSnapshot(model.StateUp)), trayPartial},
		{"only limited", running, snapPtr(testSnapshot(model.StateLimited, model.StateDown)), trayPartial},
		{"none", running, snapPtr(testSnapshot(model.StateDown, model.StateDown)), trayDown},
		{"probing only", running, snapPtr(testSnapshot(model.StateProbing)), trayDown},
		{"no links", running, snapPtr(testSnapshot()), trayDown},
		{"disabled link does not count", running, &disabled, trayPartial},
		{"missing adapter does not count", running, &missing, trayPartial},
		{"off", running, &off, trayOff},
		{"paused", running, &paused, trayPaused},
		{"running without snapshot", running, nil, trayNoService},
		{"service stopped", ServiceStatus{State: StateStopped}, snapPtr(testSnapshot(model.StateUp, model.StateUp)), trayNoService},
		{"not installed", ServiceStatus{State: StateNotInstalled}, nil, trayNoService},
		{"unresponsive", ServiceStatus{State: StateUnresponsive}, snapPtr(testSnapshot(model.StateUp, model.StateUp)), trayNoService},
		{"mismatch", ServiceStatus{State: StateMismatch}, nil, trayNoService},
		{"outdated", ServiceStatus{State: StateOutdated}, nil, trayNoService},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := trayViewFor(c.st, c.snap).Level; got != c.want {
				t.Fatalf("level %v, want %v", got, c.want)
			}
		})
	}
}

func TestTrayTooltip(t *testing.T) {
	pause := func(r model.PauseReason) *model.Snapshot {
		s := testSnapshot(model.StateUp)
		s.Power = model.PowerState{Wanted: true, Reason: r}
		return &s
	}
	off := testSnapshot(model.StateUp)
	off.Power = model.PowerState{}
	cases := []struct {
		st   ServiceStatus
		snap *model.Snapshot
		want string
	}{
		{running, snapPtr(testSnapshot(model.StateUp, model.StateUp)), "fespeed: объединено, источников: 2"},
		{running, snapPtr(testSnapshot(model.StateUp, model.StateDown)), "fespeed: работает один источник"},
		{running, snapPtr(testSnapshot(model.StateLimited)), "fespeed: связь ограничена"},
		{running, snapPtr(testSnapshot(model.StateDown)), "fespeed: нет связи"},
		{running, &off, "fespeed: выключено"},
		{running, pause(model.PauseForwarding), "fespeed: перехват приостановлен: хот-спот/ICS"},
		{running, pause(model.PauseOtherVPN), "fespeed: перехват приостановлен: другой VPN"},
		{running, pause(model.PauseAllDown), "fespeed: перехват приостановлен: нет связи"},
		{running, pause(model.PauseCrashLoop), "fespeed: перехват приостановлен: служба падала"},
		{running, pause(model.PauseDriver), "fespeed: перехват приостановлен: драйвер Wintun повреждён"},
		{running, pause(model.PauseStarting), "fespeed: запуск"},
		{running, pause("future-reason"), "fespeed: перехват приостановлен"},
		{ServiceStatus{State: StateNotInstalled}, nil, "fespeed: служба не установлена"},
		{ServiceStatus{State: StateStopped}, nil, "fespeed: служба остановлена"},
		{ServiceStatus{State: StateStarting}, nil, "fespeed: служба запускается"},
		{ServiceStatus{State: StateStarting, Detail: "служба перезапускается"}, nil, "fespeed: служба перезапускается"},
		{ServiceStatus{State: StateConnecting}, nil, "fespeed: подключение к службе"},
		{ServiceStatus{State: StateUnresponsive}, nil, "fespeed: служба не отвечает"},
		{ServiceStatus{State: StateMismatch}, nil, "fespeed: нужно обновить службу"},
		{ServiceStatus{State: StateOutdated}, nil, "fespeed: служба обновлена, закройте это окно"},
	}
	for _, c := range cases {
		if got := trayViewFor(c.st, c.snap).Tooltip; got != c.want {
			t.Errorf("tooltip %q, want %q", got, c.want)
		}
	}
}

func TestTrayMenuState(t *testing.T) {
	s := testSnapshot(model.StateUp)
	s.Mode = model.ModeMax
	v := trayViewFor(running, &s)
	if v.PowerLabel != "Выключить" || !v.Controls || v.Mode != model.ModeMax {
		t.Fatalf("view %+v", v)
	}
	s.Power = model.PowerState{Wanted: false}
	if v := trayViewFor(running, &s); v.PowerLabel != "Включить" {
		t.Fatalf("power label %q, want Включить", v.PowerLabel)
	}
	// Paused but wanted: the button turns interception off.
	s.Power = model.PowerState{Wanted: true, Reason: model.PauseLoop}
	if v := trayViewFor(running, &s); v.PowerLabel != "Выключить" {
		t.Fatalf("power label %q, want Выключить", v.PowerLabel)
	}
	if v := trayViewFor(ServiceStatus{State: StateStopped}, nil); v.Controls {
		t.Fatal("controls must be disabled without the service")
	}
	if v := trayViewFor(ServiceStatus{State: StateMismatch}, nil); v.Controls {
		t.Fatal("controls must be disabled on a protocol mismatch")
	}
	if v := trayViewFor(ServiceStatus{State: StateOutdated}, nil); v.Controls {
		t.Fatal("controls must be disabled when the service is newer than the window")
	}
}

func TestTrayPowerArgs(t *testing.T) {
	s := testSnapshot(model.StateUp)
	if on, ok := nextPower(&s); !ok || on {
		t.Fatalf("wanted -> off, got %v %v", on, ok)
	}
	s.Power.Wanted = false
	if on, ok := nextPower(&s); !ok || !on {
		t.Fatalf("not wanted -> on, got %v %v", on, ok)
	}
	if _, ok := nextPower(nil); ok {
		t.Fatal("no snapshot: power cannot be toggled")
	}
}

// changes feeds snapshots to a fresh notifier and returns the messages of
// the last one.
func changes(snaps ...model.Snapshot) []string {
	n := newLinkNotifier()
	var out []string
	for i := range snaps {
		out = n.update(&snaps[i])
	}
	return out
}

func TestLinkChanges(t *testing.T) {
	prev := testSnapshot(model.StateUp, model.StateDown, model.StateLimited)
	cur := testSnapshot(model.StateDown, model.StateDown, model.StateDown)
	msgs := changes(prev, cur)
	want := []string{
		"Источник «Кабель» потерял связь",
		"Источник «Wi-Fi» потерял связь",
	}
	if strings.Join(msgs, "|") != strings.Join(want, "|") {
		t.Fatalf("messages %q, want %q", msgs, want)
	}
	back := testSnapshot(model.StateUp, model.StateUp, model.StateDown)
	msgs = changes(prev, cur, back)
	if len(msgs) != 1 || msgs[0] != "Источник «Кабель» снова работает" {
		t.Fatalf("messages %q: only a source announced lost comes back", msgs)
	}
}

func TestLinkChangesQuietCases(t *testing.T) {
	up := testSnapshot(model.StateUp, model.StateUp)
	probing := testSnapshot(model.StateProbing, model.StateProbing)
	down := testSnapshot(model.StateDown, model.StateDown)
	if m := changes(up); len(m) != 0 {
		t.Fatalf("first snapshot: %q", m)
	}
	if m := changes(probing, up); len(m) != 0 {
		t.Fatalf("probing -> up is the normal start, got %q", m)
	}
	if m := changes(down); len(m) != 0 {
		t.Fatalf("a source that never worked is not lost, got %q", m)
	}
	if m := changes(up, up); len(m) != 0 {
		t.Fatalf("no change, got %q", m)
	}
	if m := changes(up, down, down); len(m) != 0 {
		t.Fatalf("a loss is announced once, got %q", m)
	}
	off := testSnapshot(model.StateDown, model.StateUp)
	off.Power.Wanted = false
	if m := changes(up, off); len(m) != 0 {
		t.Fatalf("interception off: no notifications, got %q", m)
	}
	if m := changes(up, off, down); len(m) != 0 {
		t.Fatalf("switching off forgets the sources, got %q", m)
	}
	disabled := testSnapshot(model.StateDown, model.StateUp)
	disabled.Links[0].Enabled = false
	if m := changes(up, disabled); len(m) != 0 {
		t.Fatalf("a source the user disabled is not a failure, got %q", m)
	}
	added := testSnapshot(model.StateUp, model.StateUp, model.StateDown)
	if m := changes(up, added); len(m) != 0 {
		t.Fatalf("a new source is not a failure, got %q", m)
	}
}

func TestLinkChangesUnplugged(t *testing.T) {
	up := testSnapshot(model.StateUp, model.StateUp)
	gone := testSnapshot(model.StateUp, model.StateProbing)
	gone.Links[1].Present = false
	replugged := testSnapshot(model.StateUp, model.StateProbing)
	if m := changes(up, gone); len(m) != 1 || m[0] != "Источник «Телефон» отключён" {
		t.Fatalf("messages %q", m)
	}
	if m := changes(up, gone, replugged); len(m) != 0 {
		t.Fatalf("probing after replug is not back yet, got %q", m)
	}
	if m := changes(up, gone, replugged, up); len(m) != 1 || m[0] != "Источник «Телефон» снова работает" {
		t.Fatalf("messages %q", m)
	}
}

// noteHarness drives a notifier with a fake clock, the way the watcher feeds
// it: link.state events and stats snapshots of the first source «Кабель».
type noteHarness struct {
	t     *testing.T
	n     *linkNotifier
	clock *fakeClock
}

func newNoteHarness(t *testing.T) *noteHarness {
	h := &noteHarness{t: t, n: newLinkNotifier(), clock: newFakeClock()}
	h.n.now = h.clock.Now
	return h
}

// event is a link.state event of «Кабель».
func (h *noteHarness) event(to model.LinkState, holdDown bool) {
	h.n.linkState(linkStateEvent{ID: "{A}", To: to, HoldDown: holdDown})
}

// snap feeds a snapshot with «Кабель» in state st and checks the messages.
func (h *noteHarness) snap(st model.LinkState, want ...string) {
	h.t.Helper()
	s := testSnapshot(st)
	got := h.n.update(&s)
	if strings.Join(got, "|") != strings.Join(want, "|") {
		h.t.Fatalf("%v: messages %q, want %q", st, got, want)
	}
}

const (
	cableLost = "Источник «Кабель» потерял связь"
	cableBack = "Источник «Кабель» снова работает"
)

func TestLinkChangesLimitedIsNotBack(t *testing.T) {
	h := newNoteHarness(t)
	h.snap(model.StateUp)
	h.snap(model.StateDown, cableLost)
	// Limited carries Russian traffic only: the source is not back yet.
	h.snap(model.StateLimited)
	// And it was never announced back, so it is not lost again.
	h.snap(model.StateDown)
	h.snap(model.StateLimited)
	h.snap(model.StateUp, cableBack)
	h.snap(model.StateUp)
}

func TestLinkChangesLimitedSourceCanBeLost(t *testing.T) {
	h := newNoteHarness(t)
	h.snap(model.StateLimited)
	h.snap(model.StateDown, cableLost)
}

func TestLinkChangesQuietDuringHoldDown(t *testing.T) {
	// Spec 6.7: no notifications during the anti-flap hold-down.
	h := newNoteHarness(t)
	h.snap(model.StateUp)
	h.event(model.StateDown, true)
	h.snap(model.StateDown)
	h.event(model.StateLimited, true)
	h.snap(model.StateLimited)
	h.event(model.StateDown, true)
	h.snap(model.StateDown)
	// Back to Up once the hold-down is over: nothing was announced, nothing
	// to take back.
	h.clock.Advance(5 * time.Second)
	h.event(model.StateUp, false)
	h.snap(model.StateUp)
}

func TestLinkChangesUpDownUpWithHoldDown(t *testing.T) {
	h := newNoteHarness(t)
	h.snap(model.StateUp)
	h.event(model.StateDown, true)
	h.snap(model.StateDown)
	h.clock.Advance(5 * time.Second)
	h.event(model.StateUp, false)
	h.snap(model.StateUp)
	// The next real loss is announced.
	h.clock.Advance(10 * time.Minute)
	h.event(model.StateDown, false)
	h.snap(model.StateDown, cableLost)
}

func TestLinkChangesLostWhenTheHoldDownEnds(t *testing.T) {
	// A source still Down after its hold-down is announced lost then. The
	// event does not say how long the hold-down lasts: the notifier waits
	// for the longest one.
	h := newNoteHarness(t)
	h.snap(model.StateUp)
	h.event(model.StateDown, true)
	h.snap(model.StateDown)
	h.clock.Advance(maxHoldDown - time.Second)
	h.snap(model.StateDown)
	h.clock.Advance(2 * time.Second)
	h.snap(model.StateDown, cableLost)
	h.snap(model.StateDown)
	h.event(model.StateUp, false)
	h.snap(model.StateUp, cableBack)
}

func TestLinkChangesHoldDownOfALostSource(t *testing.T) {
	h := newNoteHarness(t)
	h.snap(model.StateUp)
	h.event(model.StateDown, false) // first loss: no hold-down (0 s)
	h.snap(model.StateDown, cableLost)
	h.event(model.StateLimited, true)
	h.snap(model.StateLimited)
	h.clock.Advance(20 * time.Second)
	h.event(model.StateUp, false)
	h.snap(model.StateUp, cableBack)
}

func TestLinkNotifierResetForgetsHoldDowns(t *testing.T) {
	h := newNoteHarness(t)
	h.event(model.StateDown, true)
	h.n.reset()
	h.snap(model.StateUp)
	h.snap(model.StateDown, cableLost)
}

func TestLinkNotifierReset(t *testing.T) {
	n := newLinkNotifier()
	up := testSnapshot(model.StateUp)
	down := testSnapshot(model.StateDown)
	n.update(&up)
	n.reset()
	if m := n.update(&down); len(m) != 0 {
		t.Fatalf("after reset the source is unknown, got %q", m)
	}
	if m := n.update(nil); m != nil {
		t.Fatalf("nil snapshot: %q", m)
	}
}

func TestLinkTitle(t *testing.T) {
	cases := []struct {
		l    model.LinkStats
		want string
	}{
		{model.LinkStats{Kind: model.KindEthernet, Alias: "Ethernet 2"}, "Кабель"},
		{model.LinkStats{Kind: model.KindMobile}, "Телефон"},
		{model.LinkStats{Kind: model.KindWiFi, SSID: "Home"}, "Wi-Fi Home"},
		{model.LinkStats{Kind: model.KindWiFi}, "Wi-Fi"},
		{model.LinkStats{Kind: "strange"}, "Сеть"},
	}
	for _, c := range cases {
		if got := linkTitle(c.l); got != c.want {
			t.Errorf("linkTitle(%+v) = %q, want %q", c.l, got, c.want)
		}
	}
}
