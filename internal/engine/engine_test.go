package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/classify"
	"github.com/flopsy2iqq/fespeed/internal/config"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

func overrideCfg(t *testing.T, sources []model.SourceConfig, override []string, primary string) (config.Config, error) {
	t.Helper()
	cfg := config.Default()
	cfg.Sources = sources
	err := applyOverride(&cfg, []model.LinkInfo{ethInfo(), phoneInfo()}, override, primary)
	return cfg, err
}

func TestOverrideByAliasAndGUID(t *testing.T) {
	cfg, err := overrideCfg(t, nil, []string{"ethernet 5", "11111111-1111-1111-1111-111111111111"}, "")
	if err != nil {
		t.Fatal(err)
	}
	s := cfg.Sources
	if len(s) != 2 || s[0].GUID != guidPhone || !s[0].Primary || !s[0].Enabled || s[1].GUID != guidEth || s[1].Primary || !s[1].Enabled {
		t.Fatalf("sources %+v", s)
	}
	if s[0].Fingerprint != phoneInfo().Fingerprint {
		t.Fatalf("fingerprint %+v", s[0].Fingerprint)
	}
}

func TestOverrideByDescriptionAndPrimary(t *testing.T) {
	cfg, err := overrideCfg(t, nil, []string{"Realtek PCIe GbE", "Ethernet 5"}, "Ethernet 5")
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.Sources; s[0].GUID != guidEth || s[0].Primary || !s[1].Primary {
		t.Fatalf("sources %+v", s)
	}
}

func TestOverrideErrors(t *testing.T) {
	for name, c := range map[string]struct {
		override []string
		primary  string
	}{
		"unknown alias":        {[]string{"Ethernet 9"}, ""},
		"primary not listed":   {[]string{"Ethernet 2"}, "Ethernet 5"},
		"too many":             {[]string{string(guidEth), string(guidPhone), string(guidWifi), string(guidVPN), string(guidNew)}, ""},
		"unknown primary":      {nil, "Ethernet 9"},
		"primary not a source": {nil, "Ethernet 5"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := overrideCfg(t, []model.SourceConfig{src(guidEth, true)}, c.override, c.primary); err == nil {
				t.Fatal("no error")
			}
		})
	}
}

func TestOverrideAbsentGUIDIsKept(t *testing.T) {
	cfg, err := overrideCfg(t, nil, []string{string(guidWifi)}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Sources) != 1 || cfg.Sources[0].GUID != guidWifi || !cfg.Sources[0].Primary {
		t.Fatalf("sources %+v", cfg.Sources)
	}
}

func TestOverridePrimaryOnly(t *testing.T) {
	cfg, err := overrideCfg(t, []model.SourceConfig{src(guidEth, true), {GUID: guidPhone}}, nil, "Ethernet 5")
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.Sources; s[0].Primary || !s[1].Primary || !s[1].Enabled {
		t.Fatalf("sources %+v", s)
	}
}

func TestRunModeOverridesWithoutWriting(t *testing.T) {
	path := writeConfig(t, src(guidEth, true))
	if _, err := config.NewStore(path).Update(func(c *config.Config) error { c.Power = false; return nil }); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	f := newFakeOS(ethInfo(), phoneInfo())
	te := newTest(t, f, Options{ConfigPath: path, Override: []string{"Ethernet 5"}})
	cfg := te.config()
	if len(cfg.Sources) != 1 || cfg.Sources[0].GUID != guidPhone || !cfg.Power {
		t.Fatalf("run mode config %+v", cfg)
	}
	if !te.Snapshot().Power.Wanted {
		t.Fatal("run mode must want interception")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("run mode wrote the config")
	}
}

func TestNewFailsOnUnknownOverride(t *testing.T) {
	f := newFakeOS(ethInfo())
	_, err := newEngine(Options{ConfigPath: writeConfig(t), Override: []string{"Модем"}}, f.system(), newClock().Now)
	if err == nil || !strings.Contains(err.Error(), "Модем") {
		t.Fatalf("error %v", err)
	}
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// brokenConfigs prepare a config.json that can never load.
var brokenConfigs = map[string]func(t *testing.T, path string){
	"not json":       func(t *testing.T, path string) { writeFile(t, path, "{") },
	"trailing comma": func(t *testing.T, path string) { writeFile(t, path, `{"version": 1, "power": true,}`) },
	"utf-16":         func(t *testing.T, path string) { writeFile(t, path, "\xff\xfe{\x00}\x00") },
	"newer version":  func(t *testing.T, path string) { writeFile(t, path, `{"version": 2}`) },
	"five sources": func(t *testing.T, path string) {
		var b strings.Builder
		b.WriteString(`{"version": 1, "sources": [`)
		for i := range 5 {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `{"guid": "{%08d-0000-0000-0000-000000000000}", "enabled": true}`, i)
		}
		b.WriteString("]}")
		writeFile(t, path, b.String())
	},
	"too large": func(t *testing.T, path string) {
		writeFile(t, path, `{"version": 1}`+strings.Repeat(" ", configFileLimit))
	},
	"directory": func(t *testing.T, path string) {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	},
	"hard link": func(t *testing.T, path string) {
		if goruntime.GOOS != "windows" {
			t.Skip("hard links are refused only on Windows")
		}
		if err := os.Link(path, path+".other"); err != nil {
			t.Skipf("hard link: %v", err)
		}
	},
}

// TestBrokenConfigIsMovedAsideInServiceMode: a config.json that can never
// load must not keep the service from starting, or the GUI loses the pipe it
// needs to fix the settings. The service moves the file aside, starts from
// the defaults and says so in a warning until the sources are set again.
func TestBrokenConfigIsMovedAsideInServiceMode(t *testing.T) {
	for name, prep := range brokenConfigs {
		t.Run(name, func(t *testing.T) {
			path := writeConfig(t, src(guidEth, true))
			prep(t, path)
			te := newTest(t, newFakeOS(ethInfo()), Options{ConfigPath: path, Persist: true})
			if cfg := te.config(); len(cfg.Sources) != 0 || cfg.Version != config.CurrentVersion || !cfg.Power {
				t.Fatalf("config %+v, want the defaults", cfg)
			}
			bad, _ := filepath.Glob(path + ".bad-*")
			if len(bad) != 1 {
				t.Fatalf("moved-aside files %v", bad)
			}
			if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("config.json still in place: %v", err)
			}
			w := findWarning(te.Snapshot(), warnConfigReset)
			if w == nil || !strings.Contains(w.Text, bad[0]) {
				t.Fatalf("warnings %+v, want %q naming %s", te.Snapshot().Warnings, warnConfigReset, bad[0])
			}
			te.start(t)
			if p := te.Snapshot().Power; p.Active || p.Reason != model.PauseNoSources {
				t.Fatalf("power %+v, want no-sources", p)
			}
			if !hasWarning(te.Snapshot(), warnConfigReset) {
				t.Fatal("the reset warning went away before the sources were set")
			}
			// The GUI can fix it.
			if _, err := setSources(t, te, sel(guidEth, true, true)); err != nil {
				t.Fatal(err)
			}
			if cfg, err := config.NewStore(path).Load(); err != nil || len(cfg.Sources) != 1 {
				t.Fatalf("stored config %+v %v", cfg, err)
			}
			te.settle()
			if hasWarning(te.Snapshot(), warnConfigReset) {
				t.Fatal("the reset warning stayed after the sources were set")
			}
		})
	}
}

// TestBrokenConfigStillFailsRunMode: run mode shows the error on its console
// and never touches the file.
func TestBrokenConfigStillFailsRunMode(t *testing.T) {
	path := writeConfig(t)
	writeFile(t, path, "{")
	if _, err := newEngine(Options{ConfigPath: path}, newFakeOS().system(), newClock().Now); err == nil {
		t.Fatal("broken config accepted in run mode")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "{" {
		t.Fatalf("config.json %q %v, want it untouched", b, err)
	}
}

// TestBrokenConfigStartsEvenWhenItCannotBeMoved: a failed rename still
// leaves the service running on the defaults; a later save replaces the
// file.
func TestBrokenConfigStartsEvenWhenItCannotBeMoved(t *testing.T) {
	path := writeConfig(t)
	writeFile(t, path, "{")
	sys := newFakeOS().system()
	sys.moveAside = func(string, time.Time) (string, error) { return "", errors.New("access denied") }
	e, err := newEngine(Options{ConfigPath: path, Persist: true, Log: slog.New(slog.NewTextHandler(testWriter{t}, nil))}, sys, newClock().Now)
	if err != nil {
		t.Fatalf("newEngine: %v", err)
	}
	t.Cleanup(e.shutdown)
	if len(e.config().Sources) != 0 {
		t.Fatalf("config %+v", e.config())
	}
	if w := findWarning(e.Snapshot(), warnConfigReset); w == nil || !strings.Contains(w.Text, "access denied") {
		t.Fatalf("warnings %+v", e.Snapshot().Warnings)
	}
	if _, err := e.Handle(context.Background(), model.CmdPowerSet, json.RawMessage(`{"on":true}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := config.NewStore(path).Load(); err != nil {
		t.Fatalf("config after a save: %v", err)
	}
}

// blockedWriter blocks every write until release is closed, like a console
// whose QuickEdit selection stopped the output.
type blockedWriter struct{ release chan struct{} }

func (w blockedWriter) Write(p []byte) (int, error) {
	<-w.release
	return len(p), nil
}

// TestStallExitDoesNotWaitForTheLog: the watchdog exit is what removes the
// capture routes of a frozen service (spec 11); it must happen even when
// writing the log blocks.
func TestStallExitDoesNotWaitForTheLog(t *testing.T) {
	f := newFakeOS(ethInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.tune.stallLog = 100 * time.Millisecond
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	te.log = slog.New(slog.NewTextHandler(blockedWriter{release}, nil))
	go te.onStall("watchdog: stalled: engine loop\n\ngoroutine dump:\n")
	waitFor(t, func() bool { return len(f.exitCodes()) > 0 }, "the stall exit")
	if got := f.exitCodes(); !slices.Equal(got, []int{2}) {
		t.Fatalf("exit codes %v", got)
	}
}

// lockedBuffer is a log sink safe for the stall goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestStallReportGoesToADumpFile: the full goroutine dump (up to 64 MB) goes
// to its own file; the log gets a capped summary that names it.
func TestStallReportGoesToADumpFile(t *testing.T) {
	f := newFakeOS(ethInfo())
	path := writeConfig(t, src(guidEth, true))
	te := newTest(t, f, Options{ConfigPath: path})
	var logged lockedBuffer
	te.log = slog.New(slog.NewTextHandler(&logged, nil))
	report := "watchdog: stalled: engine loop\n\ngoroutine dump:\n" + strings.Repeat("goroutine 1 [running]:\n", 20000)
	te.onStall(report)
	if got := f.exitCodes(); !slices.Equal(got, []int{2}) {
		t.Fatalf("exit codes %v", got)
	}
	dumpPath := filepath.Join(filepath.Dir(path), "logs", stallDumpName)
	dump, err := os.ReadFile(dumpPath)
	if err != nil || string(dump) != report {
		t.Fatalf("dump file: %d bytes, %v; want the %d-byte report", len(dump), err, len(report))
	}
	out := logged.String()
	if !strings.Contains(out, "stalled: engine loop") || !strings.Contains(out, stallDumpName) {
		t.Fatalf("log %.300q", out)
	}
	if len(out) > 2*stallSummaryMax {
		t.Fatalf("log got %d bytes of the report, want at most about %d", len(out), stallSummaryMax)
	}
}

// oldConfigJSON is a config.json written before the stable-app defaults
// existed: no appsSeeded key; the user keeps discord.exe on the bulk list.
const oldConfigJSON = `{"version": 1, "power": true, "mode": "stable", "sources": [],
  "apps": {"sensitive": ["game.exe"], "bulk": ["discord.exe"]}}`

func classOf(te *testEngine, exe string) model.FlowClass {
	return te.class.Classify(classify.Meta{
		Proto: model.ProtoTCP,
		Src:   netip.MustParseAddrPort("172.19.0.1:50000"),
		Dst:   netip.MustParseAddrPort("149.154.167.50:443"),
		Exe:   exe,
	})
}

// TestOldConfigGetsStableAppsOnce: messengers and calls go to the stable
// source from the first start of this version on. The defaults are added to
// an older config once (an exe the user put on the bulk list stays there),
// saved, and never added again after the user removes them.
func TestOldConfigGetsStableAppsOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	writeFile(t, path, oldConfigJSON)
	te := newTest(t, newFakeOS(), Options{ConfigPath: path, Persist: true})
	want := []string{"game.exe"}
	for _, exe := range model.DefaultStableApps {
		if exe != "discord.exe" {
			want = append(want, exe)
		}
	}
	if got := te.config().Apps; !slices.Equal(got.Sensitive, want) || !slices.Equal(got.Bulk, []string{"discord.exe"}) {
		t.Fatalf("apps %+v, want sensitive %v", got, want)
	}
	stored, err := config.NewStore(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	if !stored.AppsSeeded || !slices.Equal(stored.Apps.Sensitive, want) {
		t.Fatalf("stored %+v seeded %v", stored.Apps, stored.AppsSeeded)
	}
	if c := classOf(te, "telegram.exe"); c != model.ClassSensitive {
		t.Fatalf("telegram.exe classified %v", c)
	}
	if c := classOf(te, "discord.exe"); c != model.ClassBulk {
		t.Fatalf("discord.exe classified %v, want the user's bulk choice kept", c)
	}

	// The user removes one; the next start does not bring it back.
	if _, err := te.Handle(context.Background(), model.CmdAppsRemove, raw(t, model.AppArgs{List: model.AppListSensitive, Exe: "telegram.exe"})); err != nil {
		t.Fatal(err)
	}
	again := newTest(t, newFakeOS(), Options{ConfigPath: path, Persist: true})
	if got := again.config().Apps.Sensitive; slices.Contains(got, "telegram.exe") {
		t.Fatalf("a removed default came back: %v", got)
	}
}

// TestRunModeSeedsWithoutWriting: run mode applies the defaults in memory
// only.
func TestRunModeSeedsWithoutWriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	writeFile(t, path, oldConfigJSON)
	te := newTest(t, newFakeOS(), Options{ConfigPath: path})
	if c := classOf(te, "telegram.exe"); c != model.ClassSensitive {
		t.Fatalf("telegram.exe classified %v", c)
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != oldConfigJSON {
		t.Fatalf("run mode wrote config.json: %q %v", b, err)
	}
}

func TestInitialSnapshotBeforeRun(t *testing.T) {
	te := newTest(t, newFakeOS(ethInfo()), Options{ConfigPath: writeConfig(t, src(guidEth, true)), ForcePause: model.PauseCrashLoop})
	s := te.Snapshot()
	if s.Power.Reason != model.PauseCrashLoop || len(s.Links) != 1 || s.Links[0].ID != guidEth || s.Warnings == nil || s.Links == nil {
		t.Fatalf("initial snapshot %+v", s)
	}
}

// balanceLines returns the "balance" records of a JSON log.
func balanceLines(t *testing.T, logs *lockedBuffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(logs.String(), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if rec["msg"] == "balance" {
			out = append(out, rec)
		}
	}
	return out
}

// TestBalanceLog: while traffic flows the engine logs one "balance" line
// every balanceLogEvery, none while it is idle, and one at once when traffic
// starts again. Each source is a group named by its position, with the alias
// as a value: an alias may contain spaces and dots, and that of a source
// never seen is empty (a group with an empty name spills its fields into the
// top level, where they collide).
func TestBalanceLog(t *testing.T) {
	eth := ethInfo()
	eth.Alias = "Ethernet 2.lan"
	f := newFakeOS(eth, phoneInfo())
	f.setMeasure(fixedSpeed(map[model.LinkID]float64{guidEth: 5e6, guidPhone: 15e6}))
	var logs lockedBuffer
	te := newTest(t, f, Options{
		ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false), src(guidWifi, false)),
		Log:        slog.New(slog.NewJSONHandler(&logs, nil)),
	})
	te.start(t)
	te.pumpMeasured(t, guidEth, guidPhone)
	fl := te.stats.StartFlow(flowMeta(guidPhone, model.ClassBulk))
	defer fl.End()
	busy := func(n int) {
		for range n {
			te.clk.Add(time.Second)
			fl.AddRx(1250000) // 10 Mbit/s
			te.tick()
		}
	}
	want := func(n int, what string) []map[string]any {
		t.Helper()
		lines := balanceLines(t, &logs)
		if len(lines) != n {
			t.Fatalf("%s: %d balance lines, want %d", what, len(lines), n)
		}
		return lines
	}

	want(0, "before any traffic")
	busy(1)
	rec := want(1, "first busy tick")[0]
	if _, ok := rec["state"]; ok {
		t.Fatalf("source fields at the top level: %v", rec)
	}
	if rec["rxMbps"] != 10.0 {
		t.Fatalf("total rxMbps %v, want 10", rec["rxMbps"])
	}
	for key, alias := range map[string]string{"src1": "Ethernet 2.lan", "src2": "Ethernet 5", "src3": string(guidWifi)} {
		g, ok := rec[key].(map[string]any)
		if !ok || g["alias"] != alias {
			t.Fatalf("%s = %v, want a group with alias %q (line %v)", key, rec[key], alias, rec)
		}
	}
	if g := rec["src2"].(map[string]any); g["rxMbps"] != 10.0 || g["capMbps"] != 15.0 || g["state"] != "up" {
		t.Fatalf("phone %v, want 10 of 15 Mbit/s while up", g)
	}

	busy(int(balanceLogEvery/time.Second) - 1)
	want(1, "within balanceLogEvery")
	busy(1)
	want(2, "after balanceLogEvery")

	// The download ends: no line while idle, also past balanceLogEvery.
	for range 30 {
		te.clk.Add(time.Second)
		te.tick()
	}
	want(2, "while idle")
	busy(1)
	want(3, "first busy tick after the idle time")
}
