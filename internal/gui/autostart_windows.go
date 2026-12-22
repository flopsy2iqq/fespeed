//go:build windows

package gui

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/flopsy2iqq/fespeed/internal/install"
)

// runKeyPath is the per-user autostart key (a variable so tests can use a
// scratch key).
var runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`

// runValueName is the value fespeed owns under runKeyPath.
const runValueName = "fespeed"

// installedExe is the exe the autostart entry starts: the installed copy,
// never the one the window happens to run from (spec 8, "Настройки").
func installedExe() string {
	return filepath.Join(install.InstallDir(), "fespeed.exe")
}

// autostartCommand is the command line stored in the Run key.
func autostartCommand(exe string) string {
	return `"` + exe + `" --tray`
}

// autostartEnabled reports whether the Run value exists.
func autostartEnabled() (bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("gui: open %s: %w", runKeyPath, err)
	}
	defer k.Close()
	v, _, err := k.GetStringValue(runValueName)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("gui: read autostart value: %w", err)
	}
	return strings.TrimSpace(v) != "", nil
}

// setAutostart writes or removes the Run value for exe.
func setAutostart(on bool, exe string) error {
	if !on {
		k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("gui: open %s: %w", runKeyPath, err)
		}
		defer k.Close()
		if err := k.DeleteValue(runValueName); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return fmt.Errorf("gui: remove autostart value: %w", err)
		}
		return nil
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("gui: create %s: %w", runKeyPath, err)
	}
	defer k.Close()
	if err := k.SetStringValue(runValueName, autostartCommand(exe)); err != nil {
		return fmt.Errorf("gui: write autostart value: %w", err)
	}
	return nil
}
