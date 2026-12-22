//go:build windows && fespeed_admin

package config

import (
	"os"
	"path/filepath"
	"testing"
)

// Run elevated: go test -tags fespeed_admin ./internal/config/
func TestEnsureSecureDataDirAdmin(t *testing.T) {
	p, err := dataDirPolicy()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "fespeed")
	if err := EnsureSecureDataDir(dir); err != nil {
		t.Fatalf("EnsureSecureDataDir() = %v", err)
	}
	assertSecureDir(t, p, dir)

	// An insecure replacement is moved aside and recreated.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSecureDataDir(dir); err != nil {
		t.Fatalf("EnsureSecureDataDir() on an insecure dir = %v", err)
	}
	assertSecureDir(t, p, dir)
	if got := asideEntries(t, dir); len(got) != 1 {
		t.Errorf("aside entries = %q, want 1", got)
	}
}
