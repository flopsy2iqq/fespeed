//go:build windows

package gui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"golang.org/x/sys/windows"

	"github.com/flopsy2iqq/fespeed/internal/install"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

func TestElevationError(t *testing.T) {
	if err := elevationError([]string{"install"}, nil); err != nil {
		t.Fatalf("nil error mapped to %v", err)
	}
	err := elevationError([]string{"install"}, install.ErrCancelled)
	if bridgeCode(err) != codeCancelled || err.Error() == "" {
		t.Fatalf("cancelled: %v", err)
	}
	err = elevationError([]string{"metrics", "fix"}, fmt.Errorf("wrapped: %w", &install.ExitError{Code: 5}))
	if bridgeCode(err) != codeFailed || !strings.Contains(err.Error(), "5") || !strings.Contains(err.Error(), "metrics fix") {
		t.Fatalf("exit code: %v", err)
	}
	err = elevationError([]string{"start"}, fmt.Errorf("ShellExecuteEx failed"))
	if bridgeCode(err) != codeFailed || err.Error() == "" {
		t.Fatalf("other: %v", err)
	}
}

func TestThemeBackground(t *testing.T) {
	if c := themeBackground(true); c.Red != 0x1a || c.Green != 0x1f || c.Blue != 0x27 || c.Alpha != 0xff {
		t.Fatalf("dark background %+v", c)
	}
	if c := themeBackground(false); c.Red != 0xee || c.Green != 0xf1 || c.Blue != 0xf5 || c.Alpha != 0xff {
		t.Fatalf("light background %+v", c)
	}
	_ = systemUsesDarkTheme() // must not panic whatever the registry holds
}

func TestSingleInstanceIsPerProtocol(t *testing.T) {
	// A fespeed.exe of another protocol must start next to the running
	// window, see the mismatch and offer «Обновить службу» from its own
	// folder (spec 8, 10); builds of one protocol share one window.
	if singleInstanceIDFor(model.ProtoVersion) == singleInstanceIDFor(model.ProtoVersion+1) {
		t.Fatalf("protocols %d and %d share the lock %q", model.ProtoVersion, model.ProtoVersion+1, singleInstanceIDFor(model.ProtoVersion))
	}
	if singleInstanceIDFor(3) != singleInstanceIDFor(3) {
		t.Fatal("the lock of one protocol must be stable")
	}
	if !strings.HasPrefix(singleInstanceIDFor(model.ProtoVersion), "fespeed.gui") {
		t.Fatalf("lock %q", singleInstanceIDFor(model.ProtoVersion))
	}
}

func TestWantsWindow(t *testing.T) {
	if wantsWindow([]string{`C:\x\fespeed.exe`, "--tray"}) {
		t.Fatal("an autostart launch must not pop the window up")
	}
	if !wantsWindow([]string{`C:\x\fespeed.exe`}) {
		t.Fatal("a plain second launch shows the window")
	}
}

// fakeMenuItem models a tray menu item: the Go-side flags Wails keeps and
// the state of the native (Win32) menu, which is what the user sees.
type fakeMenuItem struct {
	radio         bool
	label         string
	enabled       bool
	checked       bool // Wails' flag
	nativeChecked bool // what the popup menu shows
}

func (f *fakeMenuItem) Label() string                           { return f.label }
func (f *fakeMenuItem) SetLabel(s string) *application.MenuItem { f.label = s; return nil }
func (f *fakeMenuItem) Enabled() bool                           { return f.enabled }
func (f *fakeMenuItem) SetEnabled(on bool) *application.MenuItem {
	f.enabled = on
	return nil
}
func (f *fakeMenuItem) Checked() bool { return f.checked }
func (f *fakeMenuItem) SetChecked(on bool) *application.MenuItem {
	f.checked, f.nativeChecked = on, on
	return nil
}
func (f *fakeMenuItem) IsRadio() bool { return f.radio }

var _ trayMenuItem = (*application.MenuItem)(nil)

func TestTrayMenuItemsAndInitialState(t *testing.T) {
	menu, it := newTrayMenu(trayActions{})
	if menu == nil {
		t.Fatal("no menu")
	}
	if it.power.Label() != menuPowerOn || it.power.Enabled() || it.power.IsRadio() {
		t.Fatalf("power item: %q enabled=%v radio=%v", it.power.Label(), it.power.Enabled(), it.power.IsRadio())
	}
	if !it.stable.IsRadio() || !it.maximum.IsRadio() || !it.stable.Checked() || it.maximum.Checked() {
		t.Fatal("mode items must be a radio pair with «Стабильно» checked")
	}
	if it.stable.Label() != "Стабильно" || it.maximum.Label() != "Максимум" {
		t.Fatalf("mode labels %q, %q", it.stable.Label(), it.maximum.Label())
	}
}

func TestApplyTrayMenu(t *testing.T) {
	power := &fakeMenuItem{label: menuPowerOn}
	stable := &fakeMenuItem{radio: true, checked: true, nativeChecked: true}
	maximum := &fakeMenuItem{radio: true}
	it := trayItems{power: power, stable: stable, maximum: maximum}

	applyTrayMenu(it, trayView{PowerLabel: menuPowerOff, Controls: true, Mode: model.ModeMax})
	if power.label != menuPowerOff || !power.enabled || !stable.enabled || !maximum.enabled {
		t.Fatalf("power %+v, stable %+v, maximum %+v", power, stable, maximum)
	}
	if stable.nativeChecked || !maximum.nativeChecked {
		t.Fatalf("mode max: stable %v, maximum %v", stable.nativeChecked, maximum.nativeChecked)
	}

	applyTrayMenu(it, trayView{PowerLabel: menuPowerOn, Controls: false, Mode: model.ModeMax})
	if power.enabled || stable.enabled || maximum.enabled {
		t.Fatal("controls must be disabled without the service")
	}
}

func TestApplyTrayMenuAfterRadioClick(t *testing.T) {
	// Wails' Windows popup menu checks a clicked radio item without clearing
	// the Go flag of the other one (its radio group is never set up for tray
	// menus): after a click on «Максимум» both flags are true while the
	// native menu shows only «Максимум».
	stable := &fakeMenuItem{radio: true, enabled: true, checked: true, nativeChecked: false}
	maximum := &fakeMenuItem{radio: true, enabled: true, checked: true, nativeChecked: true}
	it := trayItems{power: &fakeMenuItem{label: menuPowerOff, enabled: true}, stable: stable, maximum: maximum}

	// The service has not confirmed the new mode (or refused it): the menu
	// must show the mode the service reports.
	applyTrayMenu(it, trayView{PowerLabel: menuPowerOff, Controls: true, Mode: model.ModeStable})
	if !stable.nativeChecked || maximum.nativeChecked {
		t.Fatalf("menu shows stable=%v maximum=%v, want only «Стабильно»", stable.nativeChecked, maximum.nativeChecked)
	}
	if !stable.checked || maximum.checked {
		t.Fatalf("flags stable=%v maximum=%v", stable.checked, maximum.checked)
	}
}

func TestWithCOMRunsInASingleThreadedApartment(t *testing.T) {
	sentinel := errors.New("result of fn")
	err := withCOM(func() error {
		// A second STA initialisation of the same thread answers S_FALSE.
		e := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED)
		if e != syscall.Errno(windows.S_FALSE) {
			if e == nil {
				windows.CoUninitialize()
			}
			return fmt.Errorf("thread is not in an STA: CoInitializeEx = %v", e)
		}
		windows.CoUninitialize()
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
	// Nested use (already initialised) works too.
	if err := withCOM(func() error { return withCOM(func() error { return nil }) }); err != nil {
		t.Fatal(err)
	}
}

type sentEvent struct {
	name string
	data any
}

// testGUI records what a guiApp did to the window, the tray and the process.
type testGUI struct {
	*guiApp
	sent     []sentEvent
	balloons []string
	shown    bool  // the window is on screen
	balErr   error // result of the tray notification

	mu    sync.Mutex
	exits int // app quits (Quit runs them on a goroutine)
}

func newTestGUI() (*guiApp, *[]sentEvent) {
	tg := newRecordingGUI()
	return tg.guiApp, &tg.sent
}

func newRecordingGUI() *testGUI {
	tg := &testGUI{shown: true}
	tg.guiApp = &guiApp{
		log:         slog.New(slog.DiscardHandler),
		notes:       newLinkNotifier(),
		watch:       newWatcher(watcherConfig{Log: slog.New(slog.DiscardHandler)}),
		trayKick:    make(chan struct{}, 1),
		emitEvent:   func(name string, data any) { tg.sent = append(tg.sent, sentEvent{name, data}) },
		windowShown: func() bool { return tg.shown },
		balloon: func(text string) error {
			tg.balloons = append(tg.balloons, text)
			return tg.balErr
		},
		exit: func() {
			tg.mu.Lock()
			tg.exits++
			tg.mu.Unlock()
		},
	}
	return tg
}

// waitExit waits for the asynchronous app quit that Quit starts.
func (tg *testGUI) waitExit(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for tg.exitCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the GUI did not quit")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (tg *testGUI) exitCount() int {
	tg.mu.Lock()
	defer tg.mu.Unlock()
	return tg.exits
}

func snapshotJSON(t *testing.T, s model.Snapshot) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGUIForwardsSnapshotsAndSourceChanges(t *testing.T) {
	g, sent := newTestGUI()
	up := testSnapshot(model.StateUp, model.StateUp)
	down := testSnapshot(model.StateUp, model.StateDown)

	g.onSnapshot(snapshotJSON(t, up), up)
	g.onSnapshot(snapshotJSON(t, down), down)

	var names []string
	for _, e := range *sent {
		names = append(names, e.name)
	}
	want := []string{eventStats, eventStats, eventToast}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("events %v, want %v", names, want)
	}
	if raw, ok := (*sent)[1].data.(json.RawMessage); !ok || string(raw) != string(snapshotJSON(t, down)) {
		t.Fatalf("fespeed:stats carries %#v, want the snapshot JSON as sent by the service", (*sent)[1].data)
	}
	if msg := (*sent)[2].data; msg != "Источник «Телефон» потерял связь" {
		t.Fatalf("toast %q", msg)
	}
	select {
	case <-g.trayKick:
	default:
		t.Fatal("a snapshot must refresh the tray")
	}
}

func TestGUIForgetsSourcesWhenTheServiceGoesAway(t *testing.T) {
	g, sent := newTestGUI()
	up := testSnapshot(model.StateUp)
	down := testSnapshot(model.StateDown)
	g.onSnapshot(snapshotJSON(t, up), up)
	g.onStatus(ServiceStatus{State: StateStarting, Detail: "служба перезапускается"})
	g.onSnapshot(snapshotJSON(t, down), down)
	for _, e := range *sent {
		if e.name == eventToast {
			t.Fatalf("a new service session is not a source failure: %v", e.data)
		}
	}
	if e := (*sent)[1]; e.name != eventService || e.data != (ServiceStatus{State: StateStarting, Detail: "служба перезапускается"}) {
		t.Fatalf("service event %+v", e)
	}
}

func TestGUIEmitsNothingWhileQuitting(t *testing.T) {
	g, sent := newTestGUI()
	g.quitting.Store(true)
	g.onStatus(ServiceStatus{State: StateRunning})
	if len(*sent) != 0 {
		t.Fatalf("events after quit: %v", *sent)
	}
}

func (tg *testGUI) toasts() []any {
	var out []any
	for _, e := range tg.sent {
		if e.name == eventToast {
			out = append(out, e.data)
		}
	}
	return out
}

func TestGUIQuitsInTheTrayWhenTheServiceIsNewer(t *testing.T) {
	// The window of the old version sits in the tray while a newer
	// fespeed.exe updates the service: it has nothing left to do.
	tg := newRecordingGUI()
	tg.shown = false
	tg.onStatus(ServiceStatus{State: StateOutdated, Detail: "версия протокола службы 2, окна 1"})
	tg.waitExit(t)
	if !tg.quitting.Load() {
		t.Fatal("quitting must be set before the app quits")
	}
}

func TestGUIExplainsANewerServiceInTheOpenWindow(t *testing.T) {
	tg := newRecordingGUI()
	st := ServiceStatus{State: StateOutdated, Detail: "версия протокола службы 2, окна 1"}
	tg.onStatus(st)
	time.Sleep(20 * time.Millisecond)
	if n := tg.exitCount(); n != 0 {
		t.Fatal("an open window stays until the user closes it")
	}
	if len(tg.sent) == 0 || tg.sent[0].name != eventService || tg.sent[0].data != st {
		t.Fatalf("events %+v, want the outdated status for the window", tg.sent)
	}
}

func TestGUICloseQuitsWhenTheServiceIsNewer(t *testing.T) {
	// Hiding an outdated window to the tray would only leave a stale icon.
	tg := newRecordingGUI()
	tg.watch.publish(ServiceStatus{State: StateOutdated})
	tg.closeToTray()
	tg.waitExit(t)
}

func TestGUINotifiesThroughTheTrayWhileTheWindowIsHidden(t *testing.T) {
	tg := newRecordingGUI()
	tg.shown = false
	up := testSnapshot(model.StateUp, model.StateUp)
	down := testSnapshot(model.StateDown, model.StateDown)
	tg.onSnapshot(snapshotJSON(t, up), up)
	tg.onSnapshot(snapshotJSON(t, down), down)
	want := "Источник «Кабель» потерял связь\nИсточник «Телефон» потерял связь"
	if len(tg.balloons) != 1 || tg.balloons[0] != want {
		t.Fatalf("tray notifications %q, want one with %q", tg.balloons, want)
	}
	if m := tg.toasts(); len(m) != 0 {
		t.Fatalf("toasts %q in a hidden window", m)
	}
}

func TestGUIJoinsTheChangesOfOneSnapshot(t *testing.T) {
	// One toast replaces the previous one: several changes go out as one text.
	tg := newRecordingGUI()
	up := testSnapshot(model.StateUp, model.StateUp)
	down := testSnapshot(model.StateDown, model.StateDown)
	tg.onSnapshot(snapshotJSON(t, up), up)
	tg.onSnapshot(snapshotJSON(t, down), down)
	m := tg.toasts()
	if len(m) != 1 || m[0] != "Источник «Кабель» потерял связь\nИсточник «Телефон» потерял связь" {
		t.Fatalf("toasts %q", m)
	}
	if len(tg.balloons) != 0 {
		t.Fatalf("tray notifications %q while the window is open", tg.balloons)
	}
}

func TestGUIFallsBackToTheWindowWhenTheTrayNotificationFails(t *testing.T) {
	tg := newRecordingGUI()
	tg.shown = false
	tg.balErr = errors.New("no tray icon")
	up := testSnapshot(model.StateUp)
	down := testSnapshot(model.StateDown)
	tg.onSnapshot(snapshotJSON(t, up), up)
	tg.onSnapshot(snapshotJSON(t, down), down)
	if m := tg.toasts(); len(m) != 1 || m[0] != "Источник «Кабель» потерял связь" {
		t.Fatalf("toasts %q", m)
	}
}

func TestGUITrayCommandFailureReachesTheHiddenUser(t *testing.T) {
	// Tray menu commands are used with the window hidden.
	tg := newRecordingGUI()
	tg.shown = false
	tg.bridge = newBridge(context.Background(), tg.watch, tg.guiApp, tg.log)
	tg.trayCommand(model.CmdPowerSet, model.PowerArgs{On: true})
	if len(tg.balloons) != 1 || tg.balloons[0] != errNoService.Message {
		t.Fatalf("tray notifications %q, want %q", tg.balloons, errNoService.Message)
	}
}

func TestGUIHoldDownSilencesSourceChanges(t *testing.T) {
	tg := newRecordingGUI()
	up := testSnapshot(model.StateUp)
	down := testSnapshot(model.StateDown)
	tg.onSnapshot(snapshotJSON(t, up), up)
	tg.onLinkState(linkStateEvent{ID: "{A}", To: model.StateDown, HoldDown: true})
	tg.onSnapshot(snapshotJSON(t, down), down)
	if m := tg.toasts(); len(m) != 0 {
		t.Fatalf("toasts %q during the hold-down", m)
	}
}
