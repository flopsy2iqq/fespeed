package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

func TestStorePath(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if got := NewStore(p).Path(); got != p {
		t.Errorf("Path() = %q, want %q", got, p)
	}
}

func TestLoadMissingFileReturnsDefault(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "nope", "config.json"))
	c, err := s.Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !reflect.DeepEqual(c, Default()) {
		t.Errorf("Load() = %+v, want Default()", c)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sub", "fespeed") // Save must create it
	s := NewStore(filepath.Join(dir, "config.json"))
	in := Default()
	in.Power = false
	in.Mode = model.ModeMax
	in.Sources = []model.SourceConfig{
		{GUID: guidA, Enabled: true, Primary: true, Fingerprint: model.Fingerprint{ComponentID: "pci\\ven_10ec", Description: "Realtek"}},
		{GUID: guidB, Enabled: true, Fingerprint: model.Fingerprint{ComponentID: "usb\\class_e0", USBVidPid: "VID_18D1&PID_4EE7"}},
	}
	in.Apps = model.Apps{Sensitive: []string{"cs2.exe"}, Bulk: []string{"steam.exe"}}
	if err := s.Save(in); err != nil {
		t.Fatalf("Save() error = %v", err)
	}
	out, err := s.Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !reflect.DeepEqual(out, in) {
		t.Errorf("round trip:\n got %+v\nwant %+v", out, in)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.json" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("directory contains %q, want only config.json (temp file left behind?)", names)
	}

	raw, err := os.ReadFile(s.Path())
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("saved file is not JSON: %v", err)
	}
	for _, key := range []string{"version", "power", "mode", "sources", "apps"} {
		if _, ok := generic[key]; !ok {
			t.Errorf("saved JSON lacks %q: %s", key, raw)
		}
	}
}

func TestSaveOverwritesExisting(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "config.json"))
	first := Default()
	first.Mode = model.ModeMax
	if err := s.Save(first); err != nil {
		t.Fatal(err)
	}
	second := Default()
	second.Power = false
	if err := s.Save(second); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, second) {
		t.Errorf("Load() = %+v, want %+v", got, second)
	}
}

func TestSaveNormalizes(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "config.json"))
	in := Default()
	in.Sources = []model.SourceConfig{src("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", true, false)}
	in.Apps.Bulk = []string{"Steam.EXE"}
	if err := s.Save(in); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := []model.SourceConfig{src(guidB, true, true)}
	if !reflect.DeepEqual(got.Sources, want) {
		t.Errorf("Sources = %+v, want %+v", got.Sources, want)
	}
	if !reflect.DeepEqual(got.Apps.Bulk, []string{"steam.exe"}) {
		t.Errorf("Apps.Bulk = %q", got.Apps.Bulk)
	}
}

func TestSaveInvalidKeepsOldFile(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "config.json"))
	good := Default()
	good.Mode = model.ModeMax
	if err := s.Save(good); err != nil {
		t.Fatal(err)
	}
	bad := Default()
	bad.Sources = []model.SourceConfig{
		src(guidA, true, true), src(guidB, true, false), src(guidC, true, false),
		src(guidD, true, false), src(guidE, true, false),
	}
	if err := s.Save(bad); !errors.Is(err, ErrTooManySources) {
		t.Fatalf("Save(5 sources) = %v, want ErrTooManySources", err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, good) {
		t.Errorf("file changed by a failed Save: %+v", got)
	}
}

func TestSaveFailureLeavesNoTempFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := os.Mkdir(p, 0o755); err != nil { // the rename over it must fail
		t.Fatal(err)
	}
	if err := NewStore(p).Save(Default()); err == nil {
		t.Fatal("Save() over a directory returned nil error")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.json" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("directory contains %q after a failed Save, want only config.json", names)
	}
}

func TestLoadBadJSON(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"version": 1, "mode": `), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStore(p).Load(); err == nil {
		t.Fatal("Load() of truncated JSON returned nil error")
	}
}

// A config.json hand-edited with Windows PowerShell 5.1 (Set-Content
// -Encoding UTF8) or "UTF-8 with BOM" in an editor starts with a BOM; the
// service must still read it.
func TestLoadAcceptsUTF8BOM(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte("\xef\xbb\xbf"+`{"version":1,"mode":"max"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := NewStore(p).Load()
	if err != nil {
		t.Fatalf("Load() of a file with a UTF-8 BOM = %v", err)
	}
	if got.Mode != model.ModeMax {
		t.Errorf("Mode = %q, want max", got.Mode)
	}
}

func TestLoadPartialFileUsesDefaults(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"mode":"max"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := NewStore(p).Load()
	if err != nil {
		t.Fatal(err)
	}
	want := Default()
	want.Mode = model.ModeMax
	want.AppsSeeded = false // the file has no appsSeeded key
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Load() = %+v, want %+v", got, want)
	}
}

func TestLoadNormalizes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	raw := `{"version":1,"power":true,"mode":"turbo",
	  "sources":[{"guid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","enabled":true,"primary":false},
	             {"guid":"garbage","enabled":true,"primary":true}],
	  "apps":{"sensitive":["Game.exe","GAME.EXE"],"bulk":null}}`
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := NewStore(p).Load()
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Version: 1, Power: true, Mode: model.ModeStable,
		Sources: []model.SourceConfig{src(guidB, true, true)},
		Apps:    model.Apps{Sensitive: []string{"game.exe"}, Bulk: []string{}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Load() =\n %+v\nwant\n %+v", got, want)
	}
}

func TestUpdate(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "config.json"))
	got, err := s.Update(func(c *Config) error {
		c.Mode = model.ModeMax
		c.Sources = append(c.Sources, src(guidA, true, false))
		return nil
	})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if got.Mode != model.ModeMax || len(got.Sources) != 1 || !got.Sources[0].Primary {
		t.Errorf("Update() returned %+v", got)
	}
	loaded, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded, got) {
		t.Errorf("persisted %+v, returned %+v", loaded, got)
	}
}

func TestUpdateFnErrorDoesNotSave(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "config.json"))
	boom := errors.New("boom")
	_, err := s.Update(func(c *Config) error {
		c.Mode = model.ModeMax
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Update() error = %v, want boom", err)
	}
	if _, err := os.Stat(s.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("config file written despite fn error (stat err %v)", err)
	}
}

func TestUpdateInvalidResult(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "config.json"))
	_, err := s.Update(func(c *Config) error {
		c.Version = 7
		return nil
	})
	if !errors.Is(err, ErrVersion) {
		t.Fatalf("Update() error = %v, want ErrVersion", err)
	}
}

func TestUpdateConcurrent(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "config.json"))
	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Update(func(c *Config) error {
				c.Apps.Bulk = append(c.Apps.Bulk, fmt.Sprintf("app%02d.exe", i))
				return nil
			})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("Update() error = %v", err)
		}
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Apps.Bulk) != n {
		t.Fatalf("got %d apps after %d concurrent updates (lost update): %q", len(got.Apps.Bulk), n, got.Apps.Bulk)
	}
	sorted := slices.Sorted(slices.Values(got.Apps.Bulk))
	for i, name := range sorted {
		if want := fmt.Sprintf("app%02d.exe", i); name != want {
			t.Errorf("apps[%d] = %q, want %q", i, name, want)
		}
	}
}
