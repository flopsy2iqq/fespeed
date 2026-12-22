//go:build windows

package engine

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// TestLockedConfigStillFailsTheStart: a read error that goes away by itself
// (an editor or a scanner holding the file without sharing) is not a broken
// file: moving it aside would throw a good config away, so the start fails
// as before and the service manager's restart retries.
func TestLockedConfigStillFailsTheStart(t *testing.T) {
	path := writeConfig(t)
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if _, err := newEngine(Options{ConfigPath: path, Persist: true}, newFakeOS().system(), newClock().Now); err == nil {
		t.Fatal("a config locked by another process was accepted")
	}
	if bad, _ := filepath.Glob(path + ".bad-*"); len(bad) != 0 {
		t.Fatalf("a good config was moved aside: %v", bad)
	}
}
