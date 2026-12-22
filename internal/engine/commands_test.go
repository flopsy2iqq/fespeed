package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/config"
	"github.com/flopsy2iqq/fespeed/internal/ipc"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

func raw(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var ie *ipc.Error
	if !errors.As(err, &ie) || ie.Code != code {
		t.Fatalf("error %v, want code %q", err, code)
	}
}

func sel(id model.LinkID, enabled, primary bool) model.SourceSelection {
	return model.SourceSelection{GUID: id, Enabled: enabled, Primary: primary}
}

func setSources(t *testing.T, te *testEngine, s ...model.SourceSelection) ([]model.SourceConfig, error) {
	t.Helper()
	out, err := te.Handle(context.Background(), model.CmdSourcesSet, raw(t, model.SourcesSetArgs{Sources: s}))
	if err != nil {
		return nil, err
	}
	return out.([]model.SourceConfig), nil
}

func TestHandleUnknownCommand(t *testing.T) {
	te := newTest(t, newFakeOS(), Options{})
	_, err := te.Handle(context.Background(), "metrics.fix", nil)
	wantCode(t, err, ipc.CodeUnknownCmd)
}

func TestHandleBadArgs(t *testing.T) {
	te := newTest(t, newFakeOS(ethInfo()), Options{})
	for _, c := range []struct {
		cmd  string
		args string
	}{
		{model.CmdPowerSet, `{`},
		{model.CmdPowerSet, `{}`},
		{model.CmdPowerSet, ``},
		{model.CmdModeSet, `{"mode":"turbo"}`},
		{model.CmdSourcesSet, `{"sources":"x"}`},
		{model.CmdWifiNetworks, `{"guid":"nope"}`},
		{model.CmdAppsAdd, `{"list":"games","exe":"a.exe"}`},
		{model.CmdAppsAdd, `{"list":"bulk","exe":"C:\\Games\\a.exe"}`},
		{model.CmdAppsAdd, `{"list":"bulk","exe":"  "}`},
		{model.CmdAppsRemove, `{"list":"bulk"}`},
	} {
		var args json.RawMessage
		if c.args != "" {
			args = json.RawMessage(c.args)
		}
		_, err := te.Handle(context.Background(), c.cmd, args)
		t.Run(c.cmd+" "+c.args, func(t *testing.T) { wantCode(t, err, ipc.CodeBadArgs) })
	}
}

func TestStatusGet(t *testing.T) {
	te := newTest(t, newFakeOS(ethInfo()), Options{ConfigPath: writeConfig(t, src(guidEth, true)), Build: "1.2.3"})
	out, err := te.Handle(context.Background(), model.CmdStatus, nil)
	if err != nil {
		t.Fatal(err)
	}
	st := out.(model.Status)
	if st.Proto != model.ProtoVersion || st.Build != "1.2.3" || st.Mode != model.ModeStable || len(st.Sources) != 1 || !st.Power.Wanted {
		t.Fatalf("status %+v", st)
	}
}

func TestPowerAndModePersist(t *testing.T) {
	path := writeConfig(t, src(guidEth, true))
	te := newTest(t, newFakeOS(ethInfo()), Options{ConfigPath: path, Persist: true})
	if _, err := te.Handle(context.Background(), model.CmdPowerSet, json.RawMessage(`{"on":false}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := te.Handle(context.Background(), model.CmdModeSet, json.RawMessage(`{"mode":"max"}`)); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.NewStore(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Power || cfg.Mode != model.ModeMax {
		t.Fatalf("stored %+v", cfg)
	}
	if te.bal.Mode() != model.ModeMax {
		t.Fatal("balancer mode not switched")
	}
	select {
	case <-te.reconfig:
	default:
		t.Fatal("loop not told to apply the change")
	}
}

func TestPowerOffStopsAndOnRestarts(t *testing.T) {
	_, te := twoSources(t, true)
	te.start(t)
	if _, err := te.Handle(context.Background(), model.CmdPowerSet, json.RawMessage(`{"on":false}`)); err != nil {
		t.Fatal(err)
	}
	te.applyConfig()
	te.settle()
	if te.ic != nil || te.Snapshot().Power.Reason != model.PauseOff {
		t.Fatalf("power %+v", te.Snapshot().Power)
	}
	if _, err := te.Handle(context.Background(), model.CmdPowerSet, json.RawMessage(`{"on":true}`)); err != nil {
		t.Fatal(err)
	}
	te.applyConfig()
	te.settle()
	if te.ic == nil {
		t.Fatalf("power on did not resume at once: %+v", te.Snapshot().Power)
	}
}

func TestSourcesSetValidation(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo(), wifiInfo(), vpnInfo(), tunInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	cases := map[string][]model.SourceSelection{
		"five sources": {sel(guidEth, true, true), sel(guidPhone, true, false), sel(guidWifi, true, false), sel(guidVPN, true, false), sel(guidTun, true, false)},
		"not a GUID":   {sel("ethernet", true, true)},
		"duplicate":    {sel(guidEth, true, true), sel("11111111-1111-1111-1111-111111111111", true, false)},
		"unknown":      {sel(guidNew, true, true)},
		"own adapter":  {sel(guidTun, true, true)},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := setSources(t, te, c...)
			wantCode(t, err, ipc.CodeBadArgs)
		})
	}
	if got := te.config().Sources; len(got) != 1 || got[0].GUID != guidEth {
		t.Fatalf("a rejected request changed the config: %+v", got)
	}
}

func TestSourcesSetAppliesAndPersists(t *testing.T) {
	path := writeConfig(t, src(guidEth, true))
	f := newFakeOS(ethInfo(), phoneInfo())
	te := newTest(t, f, Options{ConfigPath: path, Persist: true})
	got, err := setSources(t, te, sel(guidEth, true, false), sel("{22222222-2222-2222-2222-222222222222}", true, true))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Primary || !got[1].Primary || got[1].Fingerprint != phoneInfo().Fingerprint {
		t.Fatalf("sources %+v", got)
	}
	stored, err := config.NewStore(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(stored.Sources, got) {
		t.Fatalf("stored %+v", stored.Sources)
	}
	select {
	case <-te.reconfig:
	default:
		t.Fatal("loop not told to apply the sources")
	}
	te.applyConfig()
	te.refreshLinks()
	te.settle()
	if rt := te.rts[guidPhone]; rt == nil || rt.m.State() != model.StateProbing {
		t.Fatal("added source not probing")
	}
}

func TestSourcesSetNormalizesPrimary(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo(), wifiInfo())
	te := newTest(t, f, Options{})
	got, err := setSources(t, te, sel(guidEth, true, true), sel(guidPhone, true, true))
	if err != nil {
		t.Fatal(err)
	}
	if !got[0].Primary || got[1].Primary {
		t.Fatalf("two primaries: %+v", got)
	}
	got, err = setSources(t, te, sel(guidEth, false, true), sel(guidPhone, true, false), sel(guidWifi, true, false))
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Primary || !got[1].Primary || got[2].Primary {
		t.Fatalf("disabled primary: %+v", got)
	}
}

func TestSourcesSetKeepsAbsentConfiguredAndDropsUnlisted(t *testing.T) {
	wifi := wifiInfo()
	path := writeConfig(t, src(guidEth, true), src(guidPhone, false), model.SourceConfig{GUID: guidWifi, Enabled: true, Fingerprint: wifi.Fingerprint})
	f := newFakeOS(ethInfo(), phoneInfo()) // the Wi-Fi dongle is unplugged
	te := newTest(t, f, Options{ConfigPath: path})
	te.start(t)
	rel := f.lastRelay()
	got, err := setSources(t, te, sel(guidEth, true, true), sel(guidWifi, false, false))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1].GUID != guidWifi || got[1].Enabled || got[1].Fingerprint != wifi.Fingerprint {
		t.Fatalf("sources %+v", got)
	}
	te.applyConfig()
	te.refreshLinks()
	te.settle()
	if te.rts[guidPhone] != nil {
		t.Fatal("removed source still has a runtime")
	}
	if !slices.Contains(rel.linkDowns(), linkDownCall{guidPhone, true}) {
		t.Fatalf("removed source not reset: %v", rel.linkDowns())
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	stored, _ := config.NewStore(path).Load()
	if len(stored.Sources) != 3 {
		t.Fatalf("run mode (Persist=false) wrote the config: %+v", stored.Sources)
	}
}

// TestSourcesSetValidatesAgainstCurrentConfig: the "already configured"
// rule is checked against the configuration as it is after the adapter
// listing (which may take a while), not a copy taken before it: a concurrent
// sources.set or GUID adoption may have changed it meanwhile.
func TestSourcesSetValidatesAgainstCurrentConfig(t *testing.T) {
	wifi := wifiInfo()
	path := writeConfig(t, src(guidEth, true), model.SourceConfig{GUID: guidWifi, Enabled: true, Fingerprint: wifi.Fingerprint})
	f := newFakeOS(ethInfo()) // the Wi-Fi dongle is unplugged
	te := newTest(t, f, Options{ConfigPath: path})
	var once sync.Once
	f.onList = func() {
		once.Do(func() {
			// Another client forgets the dongle while this request lists adapters.
			if _, err := te.updateConfig(func(c *config.Config) error {
				c.Sources = c.Sources[:1]
				return nil
			}); err != nil {
				t.Error(err)
			}
		})
	}
	_, err := setSources(t, te, sel(guidEth, true, true), sel(guidWifi, false, false))
	wantCode(t, err, ipc.CodeBadArgs)
	if got := te.config().Sources; len(got) != 1 || got[0].GUID != guidEth {
		t.Fatalf("a forgotten absent source came back: %+v", got)
	}
}

func TestSourcesSetAllDisabledPausesNoSources(t *testing.T) {
	_, te := twoSources(t, false)
	te.start(t)
	if _, err := setSources(t, te, sel(guidEth, false, false), sel(guidPhone, false, false)); err != nil {
		t.Fatal(err)
	}
	te.applyConfig()
	te.refreshLinks()
	te.settle()
	if te.ic != nil || te.Snapshot().Power.Reason != model.PauseNoSources {
		t.Fatalf("power %+v", te.Snapshot().Power)
	}
}

func setPin(t *testing.T, te *testEngine, id model.LinkID) error {
	t.Helper()
	_, err := te.Handle(context.Background(), model.CmdSensitiveSet, raw(t, model.SensitiveArgs{GUID: id}))
	return err
}

// TestSensitiveSetPinsAndPersists: sensitive.set pins games, calls and
// messengers to a configured source; "" returns to the automatic choice.
func TestSensitiveSetPinsAndPersists(t *testing.T) {
	path := writeConfig(t, src(guidEth, true), src(guidPhone, false))
	f := newFakeOS(ethInfo(), phoneInfo())
	te := newTest(t, f, Options{ConfigPath: path, Persist: true})
	te.start(t)
	auto := te.bal.Sensitive()
	if auto == "" {
		t.Fatal("no automatic S")
	}
	pin := guidPhone
	if auto == guidPhone {
		pin = guidEth
	}
	if err := setPin(t, te, model.LinkID(strings.Trim(strings.ToLower(string(pin)), "{}"))); err != nil {
		t.Fatal(err)
	}
	if got := te.bal.Sensitive(); got != pin {
		t.Fatalf("S %s, want the pinned %s", got, pin)
	}
	stored, err := config.NewStore(path).Load()
	if err != nil || stored.SensitiveLink != pin {
		t.Fatalf("stored pin %q %v", stored.SensitiveLink, err)
	}
	select {
	case <-te.reconfig:
	default:
		t.Fatal("loop not told about the pin")
	}
	te.applyConfig()
	te.settle()
	if s := te.Snapshot(); s.SensitivePin != pin || s.SensitiveLink != pin {
		t.Fatalf("snapshot pin %q, S %q", s.SensitivePin, s.SensitiveLink)
	}

	if err := setPin(t, te, ""); err != nil {
		t.Fatal(err)
	}
	te.applyConfig()
	te.settle()
	// The balancer's hysteresis keeps S where it is until another source is
	// clearly better for a while; only the pin goes.
	if s := te.Snapshot(); s.SensitivePin != "" || s.SensitiveLink == "" {
		t.Fatalf("after unpinning: pin %q, S %q", s.SensitivePin, s.SensitiveLink)
	}
	if stored, _ := config.NewStore(path).Load(); stored.SensitiveLink != "" {
		t.Fatalf("stored pin %q after unpinning", stored.SensitiveLink)
	}
}

func TestSensitiveSetValidation(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo(), wifiInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), model.SourceConfig{GUID: guidPhone})})
	for name, args := range map[string]string{
		"no args":        ``,
		"not json":       `{`,
		"not a GUID":     `{"guid":"ethernet"}`,
		"not configured": `{"guid":"` + string(guidWifi) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			var a json.RawMessage
			if args != "" {
				a = json.RawMessage(args)
			}
			_, err := te.Handle(context.Background(), model.CmdSensitiveSet, a)
			wantCode(t, err, ipc.CodeBadArgs)
		})
	}
	if pin := te.config().SensitiveLink; pin != "" {
		t.Fatalf("a refused request set the pin %q", pin)
	}
	// A configured source may be pinned while it is disabled; the balancer
	// falls back to the automatic choice until it is a candidate.
	if err := setPin(t, te, guidPhone); err != nil {
		t.Fatal(err)
	}
}

// TestSensitivePinFromConfigAndDroppedWithItsSource: the stored pin applies
// from the start, and goes when its source is removed.
func TestSensitivePinFromConfigAndDroppedWithItsSource(t *testing.T) {
	path := writeConfig(t, src(guidEth, true), src(guidPhone, false))
	if _, err := config.NewStore(path).Update(func(c *config.Config) error { c.SensitiveLink = guidPhone; return nil }); err != nil {
		t.Fatal(err)
	}
	f := newFakeOS(ethInfo(), phoneInfo())
	te := newTest(t, f, Options{ConfigPath: path, Persist: true})
	if s := te.Snapshot(); s.SensitivePin != guidPhone {
		t.Fatalf("initial snapshot pin %q", s.SensitivePin)
	}
	te.start(t)
	if got := te.bal.Sensitive(); got != guidPhone {
		t.Fatalf("S %s, want the stored pin", got)
	}
	if _, err := setSources(t, te, sel(guidEth, true, true)); err != nil {
		t.Fatal(err)
	}
	te.applyConfig()
	te.refreshLinks()
	te.settle()
	if s := te.Snapshot(); s.SensitivePin != "" || s.SensitiveLink != guidEth {
		t.Fatalf("pin %q, S %q after removing the pinned source", s.SensitivePin, s.SensitiveLink)
	}
	if stored, _ := config.NewStore(path).Load(); stored.SensitiveLink != "" {
		t.Fatalf("stored pin %q", stored.SensitiveLink)
	}
}

func TestCandidates(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo(), wifiInfo(), vpnInfo(), tunInfo())
	f.internet[guidEth] = true
	path := writeConfig(t, src(guidEth, true), model.SourceConfig{GUID: guidNew, Enabled: true, Fingerprint: model.Fingerprint{Description: "Старый модем"}})
	te := newTest(t, f, Options{ConfigPath: path})

	cands := func(all bool) []model.Candidate {
		out, err := te.Handle(context.Background(), model.CmdSourcesCands, raw(t, model.CandidatesArgs{All: all}))
		if err != nil {
			t.Fatal(err)
		}
		return out.([]model.Candidate)
	}
	ids := func(cs []model.Candidate) []model.LinkID {
		var out []model.LinkID
		for _, c := range cs {
			out = append(out, c.Info.ID)
		}
		return out
	}

	cs := cands(false)
	if got, want := ids(cs), []model.LinkID{guidEth, guidPhone, guidWifi, guidNew}; !slices.Equal(got, want) {
		t.Fatalf("candidates %v, want %v", got, want)
	}
	eth, phone, wifi, missing := cs[0], cs[1], cs[2], cs[3]
	if !eth.Internet || !eth.Selected || !eth.Enabled || !eth.Primary || eth.Reason != "" {
		t.Fatalf("eth %+v", eth)
	}
	if phone.Internet || phone.Selected {
		t.Fatalf("phone %+v", phone)
	}
	if wifi.Internet || wifi.Reason == "" {
		t.Fatalf("disconnected Wi-Fi must be listed with its reason: %+v", wifi)
	}
	if missing.Reason != "адаптер не найден" || !missing.Selected || !missing.Enabled || missing.Info.Alias != "Старый модем" {
		t.Fatalf("missing %+v", missing)
	}

	checks := f.checks
	// "Show all" reveals overlays, never adapters that cannot be sources
	// (spec 6.12: not fespeed, not IfType 53 or 131, not loopback).
	if got := ids(cands(true)); !slices.Contains(got, guidVPN) || slices.Contains(got, guidTun) {
		t.Fatalf("all: %v", got)
	}
	if f.checks != checks+1 {
		t.Fatalf("internet checks %d -> %d, want the cache used except for the overlay", checks, f.checks)
	}
	te.clk.Add(16 * time.Second)
	cands(false)
	if f.checks != checks+3 {
		t.Fatalf("checks after expiry %d -> %d", checks, f.checks)
	}
}

func TestAppsAddMovesAndRemoves(t *testing.T) {
	path := appsConfig(t, nil) // seeded, with the stable-app defaults removed
	te := newTest(t, newFakeOS(), Options{ConfigPath: path, Persist: true})
	add := func(list, exe string) model.Apps {
		out, err := te.Handle(context.Background(), model.CmdAppsAdd, raw(t, model.AppArgs{List: list, Exe: exe}))
		if err != nil {
			t.Fatal(err)
		}
		return out.(model.Apps)
	}
	if a := add(model.AppListSensitive, " CS2.EXE "); !slices.Equal(a.Sensitive, []string{"cs2.exe"}) {
		t.Fatalf("apps %+v", a)
	}
	if a := add(model.AppListBulk, "cs2.exe"); len(a.Sensitive) != 0 || !slices.Equal(a.Bulk, []string{"cs2.exe"}) {
		t.Fatalf("apps %+v, want the exe moved to bulk", a)
	}
	out, err := te.Handle(context.Background(), model.CmdAppsRemove, raw(t, model.AppArgs{List: model.AppListBulk, Exe: "CS2.exe"}))
	if err != nil {
		t.Fatal(err)
	}
	if a := out.(model.Apps); len(a.Bulk) != 0 || a.Sensitive == nil {
		t.Fatalf("apps %+v", a)
	}
	listed, err := te.Handle(context.Background(), model.CmdAppsList, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(listed); string(b) != `{"sensitive":[],"bulk":[]}` {
		t.Fatalf("apps.list %s", b)
	}
}

func TestWifiCommands(t *testing.T) {
	f := newFakeOS(ethInfo(), wifiInfo())
	f.nets[guidWifi] = []model.WifiNetwork{{SSID: "home", SignalPct: 80, HasProfile: true, ProfileName: "home"}}
	te := newTest(t, f, Options{})
	out, err := te.Handle(context.Background(), model.CmdWifiNetworks, raw(t, model.WifiArgs{GUID: guidWifi}))
	if err != nil {
		t.Fatal(err)
	}
	if nets := out.([]model.WifiNetwork); len(nets) != 1 || nets[0].SSID != "home" {
		t.Fatalf("networks %+v", nets)
	}
	_, err = te.Handle(context.Background(), model.CmdWifiNetworks, raw(t, model.WifiArgs{GUID: guidEth}))
	wantCode(t, err, ipc.CodeBadArgs)
	_, err = te.Handle(context.Background(), model.CmdWifiConnect, raw(t, model.WifiArgs{GUID: guidWifi}))
	wantCode(t, err, ipc.CodeBadArgs)
	if _, err := te.Handle(context.Background(), model.CmdWifiConnect, raw(t, model.WifiArgs{GUID: guidWifi, Profile: "home"})); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.connects, []string{string(guidWifi) + "/home"}) {
		t.Fatalf("connects %v", f.connects)
	}
}

func TestConcurrentCommandsWhileRunning(t *testing.T) {
	f, te := twoSources(t, true)
	te.tune.tick = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- te.Run(ctx) }()
	events, unsubscribe := te.Subscribe()
	go func() {
		for range events {
		}
	}()
	defer unsubscribe()
	waitFor(t, func() bool { return te.Snapshot().Power.Active }, "interception active")

	cmds := []struct {
		cmd  string
		args string
	}{
		{model.CmdStatus, ``},
		{model.CmdModeSet, `{"mode":"max"}`},
		{model.CmdModeSet, `{"mode":"stable"}`},
		{model.CmdAppsAdd, `{"list":"sensitive","exe":"game.exe"}`},
		{model.CmdAppsRemove, `{"list":"sensitive","exe":"game.exe"}`},
		{model.CmdSourcesCands, `{"all":true}`},
		{model.CmdSourcesSet, `{"sources":[{"guid":"` + string(guidEth) + `","enabled":true,"primary":true},{"guid":"` + string(guidPhone) + `","enabled":true}]}`},
		{model.CmdFlowsList, ``},
		{model.CmdPowerSet, `{"on":true}`},
	}
	errs := make(chan error, 8)
	for w := range 8 {
		go func() {
			for i := range 40 {
				c := cmds[(w+i)%len(cmds)]
				var args json.RawMessage
				if c.args != "" {
					args = json.RawMessage(c.args)
				}
				if _, err := te.Handle(context.Background(), c.cmd, args); err != nil {
					errs <- err
					return
				}
				_ = te.Snapshot()
			}
			errs <- nil
		}()
	}
	for range 8 {
		select {
		case err := <-errs:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("commands deadlocked")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	if n := f.count("devClose"); n < 1 {
		t.Fatal("interception not torn down")
	}
}

func TestListsAreNeverNull(t *testing.T) {
	te := newTest(t, newFakeOS(), Options{})
	for _, cmd := range []string{model.CmdFlowsList, model.CmdSourcesCands} {
		out, err := te.Handle(context.Background(), cmd, nil)
		if err != nil {
			t.Fatal(err)
		}
		if b, _ := json.Marshal(out); string(b) != "[]" {
			t.Fatalf("%s: %s", cmd, b)
		}
	}
	out, err := te.Handle(context.Background(), model.CmdProcessesList, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ps := out.([]model.ProcessInfo); len(ps) != 1 || ps[0].Exe != "steam.exe" {
		t.Fatalf("processes %+v", ps)
	}
}

// appsConfig writes a config whose sensitive list holds names.
func appsConfig(t *testing.T, names []string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := config.Default()
	cfg.Apps.Sensitive = names
	if err := config.NewStore(path).Save(cfg); err != nil {
		t.Fatal(err)
	}
	return path
}

func exeNames(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%04d.exe", prefix, i)
	}
	return out
}

// TestAppsAddIsCapped: apps.add cannot grow a list without bound, or any
// interactive user could make config.json too large for the next start.
func TestAppsAddIsCapped(t *testing.T) {
	path := appsConfig(t, exeNames("s", maxAppsPerList))
	te := newTest(t, newFakeOS(), Options{ConfigPath: path, Persist: true})
	add := func(list, exe string) error {
		_, err := te.Handle(context.Background(), model.CmdAppsAdd, raw(t, model.AppArgs{List: list, Exe: exe}))
		return err
	}
	wantCode(t, add(model.AppListSensitive, "one-more.exe"), ipc.CodeBadArgs)
	// Adding a listed exe again keeps the count.
	if err := add(model.AppListSensitive, "s0000.exe"); err != nil {
		t.Fatal(err)
	}
	// Moving one to the other list frees a place.
	if err := add(model.AppListBulk, "s0001.exe"); err != nil {
		t.Fatal(err)
	}
	if err := add(model.AppListSensitive, "one-more.exe"); err != nil {
		t.Fatal(err)
	}
	wantCode(t, add(model.AppListSensitive, "two-more.exe"), ipc.CodeBadArgs)
	cfg, err := config.NewStore(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Apps.Sensitive) != maxAppsPerList || len(cfg.Apps.Bulk) != 1 {
		t.Fatalf("stored lists %d + %d", len(cfg.Apps.Sensitive), len(cfg.Apps.Bulk))
	}
}

// TestOversizedAppListsAreCutOnLoad: a hand-edited or older config with more
// entries than the cap still starts, with the lists cut to the cap.
func TestOversizedAppListsAreCutOnLoad(t *testing.T) {
	path := appsConfig(t, exeNames("s", maxAppsPerList+50))
	te := newTest(t, newFakeOS(), Options{ConfigPath: path, Persist: true})
	got := te.config().Apps.Sensitive
	if len(got) != maxAppsPerList || got[0] != "s0000.exe" {
		t.Fatalf("%d apps, first %q", len(got), got[0])
	}
}

// TestConfigSaveRefusesAFileTooLargeToLoad: a change whose file would exceed
// what Store.Load reads is refused before anything is written, so the next
// start can always load the config.
func TestConfigSaveRefusesAFileTooLargeToLoad(t *testing.T) {
	path := writeConfig(t, src(guidEth, true))
	te := newTest(t, newFakeOS(ethInfo()), Options{ConfigPath: path, Persist: true})
	long := strings.Repeat("&", 250) // 6 bytes each once JSON escapes it
	_, err := te.updateConfig(func(c *config.Config) error {
		for i := range 1000 {
			c.Apps.Bulk = append(c.Apps.Bulk, fmt.Sprintf("%s%04d.exe", long, i))
		}
		return nil
	})
	if err == nil {
		t.Fatal("a config too large to load was saved")
	}
	cfg, err := config.NewStore(path).Load()
	if err != nil {
		t.Fatalf("the stored config no longer loads: %v", err)
	}
	if len(cfg.Apps.Bulk) != 0 || len(te.config().Apps.Bulk) != 0 {
		t.Fatalf("stored %d, current %d bulk apps", len(cfg.Apps.Bulk), len(te.config().Apps.Bulk))
	}
}
