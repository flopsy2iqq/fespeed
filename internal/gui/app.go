//go:build windows

// Package gui is the fespeed window and tray icon (Wails v3). It runs
// without administrator rights, talks to the fespeed service only through
// the named pipe (internal/ipc) and starts privileged actions only by
// running fespeed.exe elevated (install.RunElevated).
package gui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/flopsy2iqq/fespeed/internal/install"
	"github.com/flopsy2iqq/fespeed/internal/ipc"
	"github.com/flopsy2iqq/fespeed/internal/logging"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

const (
	windowWidth     = 440
	windowHeight    = 660
	windowMinWidth  = 400
	windowMinHeight = 560

	// watcherStopWait bounds the wait for the watcher after the window loop
	// has ended; the process exits anyway.
	watcherStopWait = 2 * time.Second
)

// singleInstanceIDFor names the per-session lock that keeps one GUI per user
// and protocol version. A fespeed.exe of another protocol therefore starts
// next to the running window instead of only bringing it up: a newer version
// run from Downloads gets as far as its own «Обновить службу» (spec 8, 10),
// and the window of the old version quits once the service is updated (see
// onStatus). Builds of one protocol share one window.
func singleInstanceIDFor(proto int) string {
	return fmt.Sprintf("fespeed.gui.p%d", proto)
}

// Run starts the GUI process: single instance per protocol version (a second
// launch shows the existing window), a frameless 440x660 window (min
// 400x560), hidden when startHidden, with the background colour of the system
// theme, the Bridge service, the tray icon and the service watcher. It
// returns when the user quits the GUI; the service keeps running.
func Run(build string, startHidden bool) error {
	logOut, closeLog := openLog()
	defer closeLog()
	log := logging.NewJSON(logOut, slog.LevelInfo)
	log.Info("gui: start", "build", build, "hidden", startHidden)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	g := &guiApp{log: log, notes: newLinkNotifier(), trayKick: make(chan struct{}, 1)}
	g.hint = &closeHint{
		take: func() bool { return takeCloseHint(log) },
		show: func() { showCloseHint(log) },
	}
	g.watch = newWatcher(watcherConfig{
		Query: install.QueryState,
		Dial: func(ctx context.Context, verify func(uint32) bool) (serviceConn, error) {
			c, err := ipc.Dial(ctx, verify)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		Log:         log,
		OnStatus:    g.onStatus,
		OnSnapshot:  g.onSnapshot,
		OnLinkState: g.onLinkState,
	})
	g.bridge = newBridge(ctx, g.watch, g, log)

	app := application.New(application.Options{
		Name:        "fespeed",
		Description: "Объединение интернет-источников",
		Services:    []application.Service{application.NewService(g.bridge)},
		Assets: application.AssetOptions{
			Handler:        application.BundledAssetFileServer(frontendFS()),
			DisableLogging: true,
		},
		// Wails logs its own start-up at info level; keep only its problems.
		Logger: logging.NewJSON(logOut, slog.LevelWarn),
		Windows: application.WindowsOptions{
			// The window hides to the tray; only «Закрыть окно» quits.
			DisableQuitOnLastWindowClosed: true,
			// Named so the tray notifications find the tray icon's window.
			WndClass: wndClass,
		},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: singleInstanceIDFor(model.ProtoVersion),
			OnSecondInstanceLaunch: func(d application.SecondInstanceData) {
				if wantsWindow(d.Args) {
					g.showWindow()
				}
			},
		},
		OnShutdown: func() {
			g.quitting.Store(true)
			cancel()
		},
	})
	g.app = app
	g.exit = app.Quit
	g.emitEvent = func(name string, data any) { app.Event.Emit(name, data) }
	g.hidden.Store(startHidden)
	g.windowShown = func() bool { return !g.hidden.Load() && !g.window.IsMinimised() }
	g.balloon = func(text string) error {
		var err error
		// Wails changes the tray icon on the UI thread too.
		application.InvokeSync(func() { err = showTrayBalloon(balloonTitle, text) })
		return err
	}

	g.window = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:                       "main",
		Title:                      "fespeed",
		Width:                      windowWidth,
		Height:                     windowHeight,
		MinWidth:                   windowMinWidth,
		MinHeight:                  windowMinHeight,
		Frameless:                  true,
		Hidden:                     startHidden,
		URL:                        "/",
		BackgroundColour:           themeBackground(systemUsesDarkTheme()),
		DefaultContextMenuDisabled: true,
		Windows:                    application.WindowsWindow{Theme: application.SystemDefault},
	})
	// Closing the window (Alt+F4, taskbar) hides it to the tray.
	g.window.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		if g.quitting.Load() {
			return
		}
		e.Cancel()
		g.closeToTray()
	})

	watchDone := make(chan struct{})
	var started sync.Once
	var watching atomic.Bool
	app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) {
		started.Do(func() {
			watching.Store(true)
			go func() {
				defer close(watchDone)
				g.watch.run(ctx)
			}()
			// The tray is created once the app runs so it is live (and its
			// fields are no longer touched by Wails start-up goroutines)
			// before anything updates it.
			g.startTray()
			go g.trayLoop(ctx)
		})
	})

	err := app.Run()
	g.quitting.Store(true)
	cancel()
	if watching.Load() { // not when the app failed before it started
		select {
		case <-watchDone:
		case <-time.After(watcherStopWait):
		}
	}
	log.Info("gui: exit", "err", err)
	if err != nil {
		return fmt.Errorf("gui: %w", err)
	}
	return nil
}

// guiApp glues the watcher, the bridge, the window and the tray. It is the
// bridge's host.
type guiApp struct {
	log      *slog.Logger
	app      *application.App
	window   *application.WebviewWindow
	bridge   *Bridge
	watch    *watcher
	quitting atomic.Bool
	hidden   atomic.Bool // the window is hidden to the tray
	hint     *closeHint

	// emitEvent sends an event to the window (app.Event.Emit).
	emitEvent func(name string, data any)
	// windowShown reports whether the window is on screen: neither hidden
	// to the tray nor minimised.
	windowShown func() bool
	// balloon shows a notification of the tray icon (showTrayBalloon).
	balloon func(text string) error
	// exit ends the application (app.Quit).
	exit func()

	// notes is used only from the watcher goroutine (its callbacks).
	notes *linkNotifier

	trayKick chan struct{}
	trayMu   sync.Mutex
	tray     *application.SystemTray
	items    trayItems
	shown    trayView
	hasShown bool
}

type trayItems struct {
	power, stable, maximum trayMenuItem
}

// trayMenuItem is the part of *application.MenuItem the tray updates.
type trayMenuItem interface {
	Label() string
	SetLabel(string) *application.MenuItem
	Enabled() bool
	SetEnabled(bool) *application.MenuItem
	Checked() bool
	SetChecked(bool) *application.MenuItem
	IsRadio() bool
}

// ---- watcher callbacks (watcher goroutine) ----

func (g *guiApp) onStatus(st ServiceStatus) {
	if st.State != StateRunning && st.State != StateUnresponsive {
		g.notes.reset()
	}
	if st.State == StateOutdated && !g.windowShown() {
		// Another fespeed.exe updated the service; the window of the old
		// version has nothing left to do in the tray. An open window
		// explains it and offers «Закрыть окно» instead.
		g.log.Info("gui: the service is newer than this window, quitting", "detail", st.Detail)
		g.Quit()
		return
	}
	g.emit(eventService, st)
	g.kickTray()
}

func (g *guiApp) onSnapshot(raw json.RawMessage, s model.Snapshot) {
	g.emit(eventStats, raw)
	if msgs := g.notes.update(&s); len(msgs) > 0 {
		for _, msg := range msgs {
			g.log.Info("gui: source change", "msg", msg)
		}
		// One text: a later toast or balloon replaces an earlier one.
		g.tell(strings.Join(msgs, "\n"))
	}
	g.kickTray()
}

func (g *guiApp) onLinkState(ev linkStateEvent) {
	g.notes.linkState(ev)
}

// tell shows a short message: in the window while it is on screen,
// otherwise as a notification of the tray icon, which Windows 10 shows as a
// toast (Windows toast notifications proper need the go-toast module, which
// is not a dependency of this build). When the tray notification fails the
// window gets the message after all.
func (g *guiApp) tell(text string) {
	if g.quitting.Load() {
		return
	}
	if !g.windowShown() {
		err := g.balloon(text)
		if err == nil {
			return
		}
		g.log.Warn("gui: tray notification failed", "err", err)
	}
	g.emit(eventToast, text)
}

func (g *guiApp) emit(name string, data any) {
	if g.quitting.Load() {
		return
	}
	g.emitEvent(name, data)
}

// ---- host (bridge) ----

func (g *guiApp) RunElevated(args ...string) error {
	started := time.Now().Add(-time.Second)
	err := elevationError(args, withCOM(func() error { return install.RunElevated(args...) }))
	var be *bridgeError
	if errors.As(err, &be) && be.Code == codeFailed && len(args) > 0 {
		// The elevated command runs hidden; it records why it failed.
		if msg, ok := install.LastElevatedError(args[0], started); ok {
			be.Message += " " + msg
		}
	}
	return err
}

func (g *guiApp) Autostart() (bool, error) { return autostartEnabled() }

func (g *guiApp) SetAutostart(on bool) error { return setAutostart(on, installedExe()) }

func (g *guiApp) OpenWifiSettings() error {
	verb, _ := windows.UTF16PtrFromString("open")
	uri, _ := windows.UTF16PtrFromString("ms-availablenetworks:")
	return withCOM(func() error {
		return windows.ShellExecute(0, verb, uri, nil, nil, windows.SW_SHOWNORMAL)
	})
}

// HideWindow is the close button of the frameless window.
func (g *guiApp) HideWindow() { g.closeToTray() }

func (g *guiApp) MinimiseWindow() { g.window.Minimise() }

// Quit ends the GUI only; the service keeps its state. It returns at once so
// the frontend call that asked for it can complete.
func (g *guiApp) Quit() {
	g.quitting.Store(true)
	go g.exit()
}

// elevationError explains a failed install.RunElevated to the user.
func elevationError(args []string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, install.ErrCancelled) {
		return &bridgeError{codeCancelled, "Действие отменено: Windows не получила подтверждения администратора."}
	}
	var ee *install.ExitError
	if errors.As(err, &ee) {
		return &bridgeError{codeFailed, fmt.Sprintf("Команда «fespeed.exe %s» завершилась с кодом %d.", strings.Join(args, " "), ee.Code)}
	}
	return &bridgeError{codeFailed, "Не удалось запустить fespeed.exe с правами администратора: " + err.Error()}
}

// ---- window ----

// closeToTray hides the window when the user closes it; the first time on
// this account it also explains that fespeed keeps running (spec 8).
func (g *guiApp) closeToTray() {
	if g.watch.Status().State == StateOutdated {
		// The window of an old version would only leave a stale icon.
		g.Quit()
		return
	}
	g.hidden.Store(true)
	g.window.Hide()
	g.hint.closed()
}

func (g *guiApp) showWindow() {
	w := g.window
	g.hidden.Store(false)
	w.Show()
	if w.IsMinimised() {
		w.UnMinimise()
	}
	w.Focus()
}

// toggleWindow is the tray left click.
func (g *guiApp) toggleWindow() {
	w := g.window
	if w.IsVisible() && !w.IsMinimised() {
		g.hidden.Store(true)
		w.Hide()
		return
	}
	g.showWindow()
}

// wantsWindow reports whether a second launch with these arguments should
// bring the window up; the autostart launch (--tray) should not.
func wantsWindow(args []string) bool {
	return !slices.Contains(args, "--tray")
}

// themeBackground is the page background of app.css for the theme, so the
// window does not flash white before the page paints.
func themeBackground(dark bool) application.RGBA {
	if dark {
		return application.NewRGB(0x1a, 0x1f, 0x27)
	}
	return application.NewRGB(0xee, 0xf1, 0xf5)
}

// systemUsesDarkTheme reads the "apps use light theme" setting.
func systemUsesDarkTheme() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("AppsUseLightTheme")
	return err == nil && v == 0
}

// ---- tray ----

// trayActions are the handlers of the tray menu items.
type trayActions struct {
	power, stable, maximum, open, quit func()
}

// newTrayMenu builds the tray menu (spec 8): «Включить»/«Выключить», the
// mode pair, «Открыть», «Закрыть окно». The power and mode items start
// disabled until the service is connected.
func newTrayMenu(a trayActions) (*application.Menu, trayItems) {
	on := func(f func()) func(*application.Context) { return func(*application.Context) { f() } }
	menu := application.NewMenu()
	power := menu.Add(menuPowerOn).SetEnabled(false).OnClick(on(a.power))
	menu.AddSeparator()
	stable := menu.AddRadio(menuStable, true).SetEnabled(false).OnClick(on(a.stable))
	maximum := menu.AddRadio(menuMax, false).SetEnabled(false).OnClick(on(a.maximum))
	menu.AddSeparator()
	menu.Add(menuOpen).OnClick(on(a.open))
	menu.Add(menuQuit).OnClick(on(a.quit))
	return menu, trayItems{power: power, stable: stable, maximum: maximum}
}

func (g *guiApp) startTray() {
	menu, items := newTrayMenu(trayActions{
		power:   g.togglePower,
		stable:  func() { g.setMode(model.ModeStable) },
		maximum: func() { g.setMode(model.ModeMax) },
		open:    g.showWindow,
		quit:    g.Quit,
	})

	tray := g.app.SystemTray.New() // the app is running: the icon appears now
	view := trayViewFor(g.watch.Status(), nil)
	tray.SetIcon(trayIcon(view.Level))
	tray.SetTooltip(view.Tooltip)
	tray.SetMenu(menu)
	application.InvokeSync(func() {
		// Handlers are read by the tray window procedure on the main thread.
		tray.OnClick(g.toggleWindow)
	})

	g.trayMu.Lock()
	g.tray = tray
	g.items = items
	g.shown, g.hasShown = view, true
	g.trayMu.Unlock()
	g.kickTray()
}

func (g *guiApp) kickTray() {
	select {
	case g.trayKick <- struct{}{}:
	default:
	}
}

// trayLoop applies the latest state to the tray; it keeps tray updates (which
// wait for the UI thread) off the watcher goroutine.
func (g *guiApp) trayLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-g.trayKick:
		}
		if g.quitting.Load() {
			return
		}
		g.refreshTray()
	}
}

func (g *guiApp) refreshTray() {
	var snap *model.Snapshot
	if s, ok := g.watch.Snapshot(); ok {
		snap = &s
	}
	view := trayViewFor(g.watch.Status(), snap)

	g.trayMu.Lock()
	defer g.trayMu.Unlock()
	if g.tray == nil {
		return
	}
	if !g.hasShown || view.Level != g.shown.Level {
		g.tray.SetIcon(trayIcon(view.Level))
	}
	if !g.hasShown || view.Tooltip != g.shown.Tooltip {
		g.tray.SetTooltip(view.Tooltip)
	}
	g.shown, g.hasShown = view, true

	it := g.items
	application.InvokeSync(func() { applyTrayMenu(it, view) })
}

// applyTrayMenu brings the menu items in line with view. It runs on the UI
// thread, where the tray menu handles its clicks.
func applyTrayMenu(it trayItems, view trayView) {
	if it.power.Label() != view.PowerLabel {
		it.power.SetLabel(view.PowerLabel)
	}
	for _, x := range []struct {
		item    trayMenuItem
		checked bool
	}{
		{it.power, false},
		{it.stable, view.Mode == model.ModeStable},
		{it.maximum, view.Mode == model.ModeMax},
	} {
		if x.item.Enabled() != view.Controls {
			x.item.SetEnabled(view.Controls)
		}
		// The check marks are set every time, not compared with Checked():
		// a click checks its radio item in the native menu before the
		// service confirms the mode, and Wails does not clear the flag of
		// the other item of a tray menu, so the flags may not match what
		// the menu shows.
		if x.item.IsRadio() {
			x.item.SetChecked(x.checked)
		}
	}
}

func (g *guiApp) togglePower() {
	snap, ok := g.watch.Snapshot()
	if !ok {
		return
	}
	on, ok := nextPower(&snap)
	if !ok {
		return
	}
	g.trayCommand(model.CmdPowerSet, model.PowerArgs{On: on})
}

func (g *guiApp) setMode(m model.Mode) {
	g.trayCommand(model.CmdModeSet, model.ModeArgs{Mode: m})
}

// trayCommand sends a tray menu command through the bridge, like the window
// does, and reports a failure to the user (the window is usually hidden).
func (g *guiApp) trayCommand(cmd string, args any) {
	raw, err := json.Marshal(args)
	if err == nil {
		_, err = g.bridge.Invoke(cmd, raw)
	}
	if err != nil {
		g.log.Warn("gui: tray command failed", "cmd", cmd, "err", err)
		g.tell(err.Error())
	}
	g.kickTray()
}

// ---- log ----

// openLog opens %LOCALAPPDATA%\fespeed\logs\gui.log (rotated like the
// service log). Without it the GUI logs nowhere.
func openLog() (io.Writer, func()) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		if d, err := os.UserCacheDir(); err == nil {
			base = d
		}
	}
	if base == "" {
		return io.Discard, func() {}
	}
	dir := filepath.Join(base, "fespeed", "logs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return io.Discard, func() {}
	}
	f, err := logging.OpenRotating(filepath.Join(dir, "gui.log"))
	if err != nil {
		return io.Discard, func() {}
	}
	return f, func() { _ = f.Close() }
}

// withCOM runs fn on a locked OS thread with a single-threaded COM
// apartment. ShellExecute and ShellExecuteEx may hand the request to shell
// extensions or protocol handlers through COM and need it initialised on the
// calling thread; Wails calls bound methods on arbitrary goroutines.
func withCOM(fn func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	switch err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED|windows.COINIT_DISABLE_OLE1DDE); err {
	case nil, syscall.Errno(windows.S_FALSE):
		// Initialised now or already an STA: balance the call.
		defer windows.CoUninitialize()
	default:
		// RPC_E_CHANGED_MODE: the thread already has a multithreaded
		// apartment, which ShellExecute also works in. Anything else: try
		// anyway, the call reports its own failure.
	}
	return fn()
}
