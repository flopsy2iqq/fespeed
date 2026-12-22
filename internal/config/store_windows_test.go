//go:build windows

package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestLoadRejectsHardLinkedFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	s := NewStore(p)
	if err := s.Save(Default()); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(p, filepath.Join(dir, "other-name.json")); err != nil {
		t.Skipf("cannot create hard link: %v", err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrUnsafeFile) {
		t.Fatalf("Load() of a file with 2 hard links = %v, want ErrUnsafeFile", err)
	}
}

func TestFileOwnerTrusted(t *testing.T) {
	wellKnown := func(k windows.WELL_KNOWN_SID_TYPE) *windows.SID {
		t.Helper()
		sid, err := windows.CreateWellKnownSid(k)
		if err != nil {
			t.Fatal(err)
		}
		return sid
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		sid  *windows.SID
		want bool
	}{
		{"SYSTEM", wellKnown(windows.WinLocalSystemSid), true},
		{"Administrators", wellKnown(windows.WinBuiltinAdministratorsSid), true},
		{"process user", tu.User.Sid, true},
		{"Users", wellKnown(windows.WinBuiltinUsersSid), false},
		{"Everyone", wellKnown(windows.WinWorldSid), false},
		{"Authenticated Users", wellKnown(windows.WinAuthenticatedUserSid), false},
	}
	for _, tt := range tests {
		if got := fileOwnerTrusted(tt.sid); got != tt.want {
			t.Errorf("fileOwnerTrusted(%s %s) = %v, want %v", tt.name, tt.sid, got, tt.want)
		}
	}
}

// The service (LocalSystem) trusts only SYSTEM and Administrators; a file
// owned by an ordinary user must not be read (spec 11: the owner is checked
// before reading).
func TestLoadRejectsUntrustedOwner(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"version":1,"mode":"max"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// An elevated process (a CI runner) creates files owned by Administrators.
	user, err := processUser()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, user, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	saved := fileOwnerTrusted
	t.Cleanup(func() { fileOwnerTrusted = saved })
	fileOwnerTrusted = func(sid *windows.SID) bool {
		return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
	}
	if _, err := NewStore(p).Load(); !errors.Is(err, ErrUnsafeFile) {
		t.Fatalf("Load() of a user-owned file under the service policy = %v, want ErrUnsafeFile", err)
	}

	fileOwnerTrusted = saved
	if c, err := NewStore(p).Load(); err != nil || c.Mode != "max" {
		t.Fatalf("Load() of a file owned by the process user = %+v, %v", c, err)
	}
}

func TestLoadRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.json")
	if err := os.WriteFile(real, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "config.json")
	if err := os.Symlink(real, p); err != nil {
		t.Skipf("cannot create symlink (needs developer mode or privilege): %v", err)
	}
	if _, err := NewStore(p).Load(); !errors.Is(err, ErrUnsafeFile) {
		t.Fatalf("Load() of a symlink = %v, want ErrUnsafeFile", err)
	}
}
