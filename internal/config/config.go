// Package config holds the persistent settings of fespeed (spec 12): the
// config.json schema, its normalization and validation, and an atomic file
// store. The core of the package is OS-independent; the hardening of the data
// directory (spec 11) lives in secure_windows.go.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// CurrentVersion is the only config.json schema version this build understands.
const CurrentVersion = 1

// Config is the content of config.json.
type Config struct {
	Version int                  `json:"version"` // 1
	Power   bool                 `json:"power"`
	Mode    model.Mode           `json:"mode"`
	Sources []model.SourceConfig `json:"sources"`
	Apps    model.Apps           `json:"apps"`
	// SensitiveLink is the source the user chose for games, calls and stable
	// apps; "" lets the balancer pick the most stable one.
	SensitiveLink model.LinkID `json:"sensitiveLink,omitempty"`
	// AppsSeeded records that model.DefaultStableApps were added to
	// Apps.Sensitive once, so a user who removes them is not overruled.
	AppsSeeded bool `json:"appsSeeded"`
}

// Validation errors. Validate wraps them with details; test with errors.Is.
var (
	ErrVersion        = errors.New("unsupported config version")
	ErrMode           = errors.New("invalid mode")
	ErrTooManySources = errors.New("too many sources")
	ErrBadGUID        = errors.New("source GUID is not canonical")
	ErrDuplicateGUID  = errors.New("duplicate source GUID")
	ErrPrimary        = errors.New("more than one primary source")
)

// Default returns the configuration used when no config.json exists.
func Default() Config {
	return Config{
		Version:    CurrentVersion,
		Power:      true,
		Mode:       model.ModeStable,
		Sources:    []model.SourceConfig{},
		Apps:       model.Apps{Sensitive: append([]string(nil), model.DefaultStableApps...), Bulk: []string{}},
		AppsSeeded: true,
	}
}

// SeedApps adds model.DefaultStableApps to the sensitive list once (for
// configurations written before the defaults existed). It reports whether c
// changed.
func (c *Config) SeedApps() bool {
	if c.AppsSeeded {
		return false
	}
	c.AppsSeeded = true
	for _, exe := range model.DefaultStableApps {
		if !slices.Contains(c.Apps.Sensitive, exe) && !slices.Contains(c.Apps.Bulk, exe) {
			c.Apps.Sensitive = append(c.Apps.Sensitive, exe)
		}
	}
	return true
}

// Normalize repairs c in place so that it passes Validate whenever that is
// possible without guessing:
//   - source GUIDs are put in canonical form (model.NormalizeLinkID); entries
//     whose GUID is not a GUID are dropped, as are later duplicates;
//   - only enabled sources may be primary, and when any source is enabled
//     exactly one of them is: the first one marked primary, else the first
//     enabled one;
//   - app exe names are trimmed, lower-cased and de-duplicated; empty names
//     and names containing a path separator are dropped;
//   - an unknown mode becomes stable;
//   - nil slices become empty so the JSON form always has arrays.
//
// The version and the number of sources are left for Validate to judge.
func (c *Config) Normalize() {
	if !c.Mode.Valid() {
		c.Mode = model.ModeStable
	}
	c.Sources = normalizeSources(c.Sources)
	c.Apps.Sensitive = normalizeExeList(c.Apps.Sensitive)
	c.Apps.Bulk = normalizeExeList(c.Apps.Bulk)
	// A pinned sensitive source must be one of the configured sources.
	if pin := model.NormalizeLinkID(string(c.SensitiveLink)); pin == "" || !slices.ContainsFunc(c.Sources, func(s model.SourceConfig) bool { return s.GUID == pin }) {
		c.SensitiveLink = ""
	} else {
		c.SensitiveLink = pin
	}
}

func normalizeSources(in []model.SourceConfig) []model.SourceConfig {
	out := make([]model.SourceConfig, 0, len(in))
	seen := make(map[model.LinkID]bool, len(in))
	for _, s := range in {
		id := model.NormalizeLinkID(string(s.GUID))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		s.GUID = id
		if !s.Enabled {
			s.Primary = false
		}
		out = append(out, s)
	}

	primary := -1
	for i := range out {
		if out[i].Primary {
			if primary < 0 {
				primary = i
			} else {
				out[i].Primary = false
			}
		}
	}
	if primary < 0 {
		for i := range out {
			if out[i].Enabled {
				out[i].Primary = true
				break
			}
		}
	}
	return out
}

func normalizeExeList(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, name := range in {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || strings.ContainsAny(name, `/\`) || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

// Validate reports the first problem that makes c unfit to be saved: a
// version other than 1, an unknown mode, more than model.MaxSources sources,
// a GUID that is not canonical, a duplicate GUID, or more than one primary.
func (c Config) Validate() error {
	if c.Version != CurrentVersion {
		return fmt.Errorf("config: %w: %d", ErrVersion, c.Version)
	}
	if !c.Mode.Valid() {
		return fmt.Errorf("config: %w: %q", ErrMode, c.Mode)
	}
	if len(c.Sources) > model.MaxSources {
		return fmt.Errorf("config: %w: %d, at most %d", ErrTooManySources, len(c.Sources), model.MaxSources)
	}
	seen := make(map[model.LinkID]bool, len(c.Sources))
	primaries := 0
	for _, s := range c.Sources {
		if id := model.NormalizeLinkID(string(s.GUID)); id == "" || id != s.GUID {
			return fmt.Errorf("config: %w: %q", ErrBadGUID, s.GUID)
		}
		if seen[s.GUID] {
			return fmt.Errorf("config: %w: %s", ErrDuplicateGUID, s.GUID)
		}
		seen[s.GUID] = true
		if s.Primary {
			primaries++
		}
	}
	if primaries > 1 {
		return fmt.Errorf("config: %w: %d", ErrPrimary, primaries)
	}
	return nil
}

// DataDir returns %ProgramData%\fespeed, falling back to C:\ProgramData when
// the ProgramData variable is not set.
func DataDir() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "fespeed")
}

// DefaultPath returns the location of config.json inside DataDir.
func DefaultPath() string {
	return filepath.Join(DataDir(), "config.json")
}
