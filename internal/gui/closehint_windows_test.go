//go:build windows

package gui

import (
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// useTestHintKey points the close-hint flag at a throw-away key under HKCU.
func useTestHintKey(t *testing.T) string {
	t.Helper()
	path := fmt.Sprintf(`Software\fespeed-gui-test-hint-%d-%d`, os.Getpid(), time.Now().UnixNano())
	old := hintKeyPath
	hintKeyPath = path
	t.Cleanup(func() {
		hintKeyPath = old
		_ = registry.DeleteKey(registry.CURRENT_USER, path)
	})
	return path
}

func TestTakeCloseHintPersists(t *testing.T) {
	path := useTestHintKey(t)
	if !takeCloseHint(nil) {
		t.Fatal("first close on this account: the hint is due")
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("flag key: %v", err)
	}
	v, _, err := k.GetIntegerValue(hintValueName)
	k.Close()
	if err != nil || v != 1 {
		t.Fatalf("flag %d, %v", v, err)
	}
	if takeCloseHint(nil) {
		t.Fatal("the hint is shown once per account, not per launch")
	}
}
