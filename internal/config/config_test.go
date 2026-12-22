package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

const (
	guidA = "{11111111-2222-3333-4444-555555555555}"
	guidB = "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"
	guidC = "{0A0B0C0D-0000-1111-2222-333344445555}"
	guidD = "{DEADBEEF-0000-0000-0000-000000000001}"
	guidE = "{DEADBEEF-0000-0000-0000-000000000002}"
)

func src(guid string, enabled, primary bool) model.SourceConfig {
	return model.SourceConfig{GUID: model.LinkID(guid), Enabled: enabled, Primary: primary}
}

func TestDefault(t *testing.T) {
	c := Default()
	if c.Version != 1 {
		t.Errorf("Version = %d, want 1", c.Version)
	}
	if !c.Power {
		t.Errorf("Power = false, want true")
	}
	if c.Mode != model.ModeStable {
		t.Errorf("Mode = %q, want %q", c.Mode, model.ModeStable)
	}
	if len(c.Sources) != 0 {
		t.Errorf("Sources = %v, want none", c.Sources)
	}
	if !slices.Equal(c.Apps.Sensitive, model.DefaultStableApps) || len(c.Apps.Bulk) != 0 {
		t.Errorf("Apps = %+v, want the stable-app defaults", c.Apps)
	}
	if err := c.Validate(); err != nil {
		t.Errorf("Default().Validate() = %v", err)
	}
}

func TestNormalizeSources(t *testing.T) {
	tests := []struct {
		name string
		in   []model.SourceConfig
		want []model.SourceConfig
	}{
		{
			name: "guid canonical form",
			in:   []model.SourceConfig{src("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", true, true)},
			want: []model.SourceConfig{src(guidB, true, true)},
		},
		{
			name: "invalid guid dropped",
			in:   []model.SourceConfig{src("not-a-guid", true, true), src(guidA, true, false)},
			want: []model.SourceConfig{src(guidA, true, true)},
		},
		{
			name: "duplicate guid keeps first",
			in: []model.SourceConfig{
				src(guidB, true, false),
				src("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}", false, false),
				src(guidA, true, true),
			},
			want: []model.SourceConfig{src(guidB, true, false), src(guidA, true, true)},
		},
		{
			name: "primary cleared on disabled source",
			in:   []model.SourceConfig{src(guidA, false, true), src(guidB, true, false)},
			want: []model.SourceConfig{src(guidA, false, false), src(guidB, true, true)},
		},
		{
			name: "first primary among enabled kept",
			in: []model.SourceConfig{
				src(guidA, true, false),
				src(guidB, true, true),
				src(guidC, true, true),
			},
			want: []model.SourceConfig{
				src(guidA, true, false),
				src(guidB, true, true),
				src(guidC, true, false),
			},
		},
		{
			name: "first enabled becomes primary when none is",
			in: []model.SourceConfig{
				src(guidA, false, false),
				src(guidB, true, false),
				src(guidC, true, false),
			},
			want: []model.SourceConfig{
				src(guidA, false, false),
				src(guidB, true, true),
				src(guidC, true, false),
			},
		},
		{
			name: "no enabled source means no primary",
			in:   []model.SourceConfig{src(guidA, false, true), src(guidB, false, false)},
			want: []model.SourceConfig{src(guidA, false, false), src(guidB, false, false)},
		},
		{
			name: "fingerprint kept",
			in: []model.SourceConfig{{
				GUID: guidA, Enabled: true, Primary: true,
				Fingerprint: model.Fingerprint{ComponentID: "usb\\class_e0", USBVidPid: "VID_18D1&PID_4EE7"},
			}},
			want: []model.SourceConfig{{
				GUID: guidA, Enabled: true, Primary: true,
				Fingerprint: model.Fingerprint{ComponentID: "usb\\class_e0", USBVidPid: "VID_18D1&PID_4EE7"},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Default()
			c.Sources = tt.in
			c.Normalize()
			if !reflect.DeepEqual(c.Sources, tt.want) {
				t.Errorf("Sources =\n %+v\nwant\n %+v", c.Sources, tt.want)
			}
		})
	}
}

func TestNormalizeApps(t *testing.T) {
	c := Default()
	c.Apps = model.Apps{
		Sensitive: []string{"Game.EXE", "game.exe", " discord.exe ", "", `C:\Games\x.exe`, "dir/y.exe"},
		Bulk:      []string{"qBittorrent.exe", "QBITTORRENT.EXE", "steam.exe"},
	}
	c.Normalize()
	wantSens := []string{"game.exe", "discord.exe"}
	wantBulk := []string{"qbittorrent.exe", "steam.exe"}
	if !reflect.DeepEqual(c.Apps.Sensitive, wantSens) {
		t.Errorf("Sensitive = %q, want %q", c.Apps.Sensitive, wantSens)
	}
	if !reflect.DeepEqual(c.Apps.Bulk, wantBulk) {
		t.Errorf("Bulk = %q, want %q", c.Apps.Bulk, wantBulk)
	}
}

func TestNormalizeMode(t *testing.T) {
	for _, tt := range []struct {
		in, want model.Mode
	}{
		{"", model.ModeStable},
		{"fast", model.ModeStable},
		{model.ModeMax, model.ModeMax},
		{model.ModeStable, model.ModeStable},
	} {
		c := Default()
		c.Mode = tt.in
		c.Normalize()
		if c.Mode != tt.want {
			t.Errorf("Normalize mode %q = %q, want %q", tt.in, c.Mode, tt.want)
		}
	}
}

func TestNormalizeNilSlicesBecomeEmpty(t *testing.T) {
	c := Config{Version: 1, Mode: model.ModeStable}
	c.Normalize()
	if c.Sources == nil || c.Apps.Sensitive == nil || c.Apps.Bulk == nil {
		t.Errorf("nil slices left after Normalize: %+v", c)
	}
}

func TestValidate(t *testing.T) {
	five := []model.SourceConfig{
		src(guidA, true, true), src(guidB, true, false), src(guidC, true, false),
		src(guidD, true, false), src(guidE, true, false),
	}
	tests := []struct {
		name   string
		modify func(c *Config)
		want   error
	}{
		{"default", func(c *Config) {}, nil},
		{"max sources", func(c *Config) { c.Sources = five[:model.MaxSources] }, nil},
		{"version 0", func(c *Config) { c.Version = 0 }, ErrVersion},
		{"version 2", func(c *Config) { c.Version = 2 }, ErrVersion},
		{"bad mode", func(c *Config) { c.Mode = "fast" }, ErrMode},
		{"too many sources", func(c *Config) { c.Sources = five }, ErrTooManySources},
		{"lower-case guid", func(c *Config) {
			c.Sources = []model.SourceConfig{src("{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}", true, true)}
		}, ErrBadGUID},
		{"guid without braces", func(c *Config) {
			c.Sources = []model.SourceConfig{src("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", true, true)}
		}, ErrBadGUID},
		{"empty guid", func(c *Config) {
			c.Sources = []model.SourceConfig{src("", true, true)}
		}, ErrBadGUID},
		{"garbage guid", func(c *Config) {
			c.Sources = []model.SourceConfig{src("not-a-guid", true, true)}
		}, ErrBadGUID},
		{"duplicate guid", func(c *Config) {
			c.Sources = []model.SourceConfig{src(guidA, true, true), src(guidA, false, false)}
		}, ErrDuplicateGUID},
		{"two primaries", func(c *Config) {
			c.Sources = []model.SourceConfig{src(guidA, true, true), src(guidB, true, true)}
		}, ErrPrimary},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := Default()
			tt.modify(&c)
			err := c.Validate()
			if tt.want == nil {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("Validate() = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestDataDir(t *testing.T) {
	t.Setenv("ProgramData", `D:\PD`)
	if got, want := DataDir(), filepath.Join(`D:\PD`, "fespeed"); got != want {
		t.Errorf("DataDir() = %q, want %q", got, want)
	}
	if got, want := DefaultPath(), filepath.Join(`D:\PD`, "fespeed", "config.json"); got != want {
		t.Errorf("DefaultPath() = %q, want %q", got, want)
	}
	t.Setenv("ProgramData", "")
	if got, want := DataDir(), filepath.Join(`C:\ProgramData`, "fespeed"); got != want {
		t.Errorf("DataDir() fallback = %q, want %q", got, want)
	}
}

func TestSeedAppsOnce(t *testing.T) {
	c := Config{Version: CurrentVersion, Mode: model.ModeStable, Apps: model.Apps{Sensitive: []string{}, Bulk: []string{"telegram.exe"}}}
	if !c.SeedApps() {
		t.Fatal("first SeedApps must change the config")
	}
	if slices.Contains(c.Apps.Sensitive, "telegram.exe") {
		t.Fatal("an app the user put in the bulk list must not be seeded into sensitive")
	}
	if !slices.Contains(c.Apps.Sensitive, "discord.exe") {
		t.Fatalf("defaults missing: %v", c.Apps.Sensitive)
	}
	c.Apps.Sensitive = nil // the user removed them all
	if c.SeedApps() || len(c.Apps.Sensitive) != 0 {
		t.Fatal("SeedApps must run only once")
	}
}

func TestDefaultHasStableApps(t *testing.T) {
	c := Default()
	if !c.AppsSeeded || !slices.Contains(c.Apps.Sensitive, "discord.exe") {
		t.Fatalf("default config: seeded=%v sensitive=%v", c.AppsSeeded, c.Apps.Sensitive)
	}
}

func TestNormalizeSensitiveLink(t *testing.T) {
	id := model.LinkID("{1A2B3C4D-1111-4A01-8B01-0123456789A1}")
	c := Default()
	c.Sources = []model.SourceConfig{{GUID: id, Enabled: true, Primary: true}}
	c.SensitiveLink = "{1a2b3c4d-1111-4a01-8b01-0123456789a1}"
	c.Normalize()
	if c.SensitiveLink != id {
		t.Fatalf("pin not normalised: %q", c.SensitiveLink)
	}
	c.SensitiveLink = "{0A2B3C4D-2222-4A02-8B02-0123456789A2}"
	c.Normalize()
	if c.SensitiveLink != "" {
		t.Fatalf("pin to an unconfigured source kept: %q", c.SensitiveLink)
	}
}

func TestLoadOldFileIsNotSeeded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	old := `{"version":1,"power":true,"mode":"stable","sources":[],"apps":{"sensitive":[],"bulk":[]}}`
	if err := os.WriteFile(path, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := NewStore(path).Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.AppsSeeded {
		t.Fatal("a file without appsSeeded must load as not seeded")
	}
	if !c.SeedApps() || !slices.Contains(c.Apps.Sensitive, "discord.exe") {
		t.Fatalf("seeding failed: %v", c.Apps.Sensitive)
	}
}
