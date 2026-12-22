//go:build windows

package gui

import (
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// useTestRunKey points the autostart code at a throw-away key under HKCU so
// the test never touches the real Run key.
func useTestRunKey(t *testing.T) string {
	t.Helper()
	parent := fmt.Sprintf(`Software\fespeed-gui-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	path := parent + `\Run`
	old := runKeyPath
	runKeyPath = path
	t.Cleanup(func() {
		runKeyPath = old
		_ = registry.DeleteKey(registry.CURRENT_USER, path)
		_ = registry.DeleteKey(registry.CURRENT_USER, parent)
	})
	return path
}

func TestAutostartCommand(t *testing.T) {
	got := autostartCommand(`C:\Program Files\fespeed\fespeed.exe`)
	if want := `"C:\Program Files\fespeed\fespeed.exe" --tray`; got != want {
		t.Fatalf("command %q, want %q", got, want)
	}
}

func TestAutostartRoundTrip(t *testing.T) {
	path := useTestRunKey(t)
	exe := `C:\Program Files\fespeed\fespeed.exe`

	if on, err := autostartEnabled(); err != nil || on {
		t.Fatalf("missing key: %v, %v", on, err)
	}
	if err := setAutostart(false, exe); err != nil {
		t.Fatalf("disable without a key: %v", err)
	}
	if err := setAutostart(true, exe); err != nil {
		t.Fatal(err)
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	v, typ, err := k.GetStringValue(runValueName)
	k.Close()
	if err != nil || typ != registry.SZ || v != autostartCommand(exe) {
		t.Fatalf("value %q (type %d, %v)", v, typ, err)
	}
	if on, err := autostartEnabled(); err != nil || !on {
		t.Fatalf("after enable: %v, %v", on, err)
	}
	if err := setAutostart(false, exe); err != nil {
		t.Fatal(err)
	}
	if on, err := autostartEnabled(); err != nil || on {
		t.Fatalf("after disable: %v, %v", on, err)
	}
	if err := setAutostart(false, exe); err != nil {
		t.Fatalf("disable twice: %v", err)
	}
}
