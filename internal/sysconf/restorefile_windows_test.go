package sysconf

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// TestMain relaxes the restore.json owner policy for the unit tests: they run
// unelevated, so they cannot create files owned by Administrators and the
// files they create are owned by the current user. Tests of the policy itself
// switch back with productionRestorePolicy.
func TestMain(m *testing.M) {
	user, err := currentUserSID()
	if err != nil {
		fmt.Fprintln(os.Stderr, "current user SID:", err)
		os.Exit(1)
	}
	restoreFileSDDL = ""
	trustedRestoreOwner = func(s *windows.SID) bool {
		return isTrustedRestoreOwner(s) || s.Equals(user)
	}
	os.Exit(m.Run())
}

func currentUserSID() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return tu.User.Sid.Copy()
}

func productionRestorePolicy(t *testing.T) {
	t.Helper()
	oldSDDL, oldTrust := restoreFileSDDL, trustedRestoreOwner
	restoreFileSDDL, trustedRestoreOwner = adminRestoreSDDL, isTrustedRestoreOwner
	t.Cleanup(func() { restoreFileSDDL, trustedRestoreOwner = oldSDDL, oldTrust })
}

func fileOwner(t *testing.T, path string) *windows.SID {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("owner of %s: %v", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatalf("owner of %s: %v", path, err)
	}
	return owner
}

func wellKnown(t *testing.T, typ windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	t.Helper()
	s, err := windows.CreateWellKnownSid(typ)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTrustedRestoreOwner(t *testing.T) {
	user, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		sid  *windows.SID
		want bool
	}{
		{"SYSTEM", wellKnown(t, windows.WinLocalSystemSid), true},
		{"Administrators", wellKnown(t, windows.WinBuiltinAdministratorsSid), true},
		{"Users", wellKnown(t, windows.WinBuiltinUsersSid), false},
		{"Everyone", wellKnown(t, windows.WinWorldSid), false},
		{"current user", user, user.IsWellKnown(windows.WinLocalSystemSid)},
	}
	for _, tc := range tests {
		if got := isTrustedRestoreOwner(tc.sid); got != tc.want {
			t.Errorf("isTrustedRestoreOwner(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A restore.json owned by an ordinary account could have been rewritten by
// that account's non-elevated programs through owner rights (spec 11).
func TestReadRestoreRejectsUntrustedOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restore.json")
	if err := writeRestore(path, []metricEntry{{LUID: luidEth, GUID: guidEth, Metric: 25}}); err != nil {
		t.Fatal(err)
	}
	if isTrustedRestoreOwner(fileOwner(t, path)) {
		t.Skip("test files are owned by SYSTEM or Administrators in this session")
	}
	productionRestorePolicy(t)
	if _, _, err := readRestore(path); !errors.Is(err, errUnsafeRestoreFile) {
		t.Fatalf("readRestore of a user-owned file = %v, want errUnsafeRestoreFile", err)
	}
}

func TestFixMetricsRejectsUntrustedRestoreFile(t *testing.T) {
	f := installFake(t, threeInterfaces())
	path := filepath.Join(t.TempDir(), "restore.json")
	if err := writeRestore(path, []metricEntry{{LUID: luidEth, GUID: guidEth, Metric: 25}}); err != nil {
		t.Fatal(err)
	}
	if isTrustedRestoreOwner(fileOwner(t, path)) {
		t.Skip("test files are owned by SYSTEM or Administrators in this session")
	}
	productionRestorePolicy(t)
	if err := FixMetrics(luidEth, []uint64{luidMobile}, path); err == nil {
		t.Fatal("FixMetrics accepted a restore file with an untrusted owner")
	}
	if err := RestoreMetrics(path); err == nil {
		t.Fatal("RestoreMetrics accepted a restore file with an untrusted owner")
	}
	if n := f.setCount(); n != 0 {
		t.Fatalf("setter called %d times, want 0", n)
	}
}

func TestReadRestoreRejectsHardLink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "restore.json")
	if err := writeRestore(path, []metricEntry{{LUID: luidEth, GUID: guidEth, Metric: 25}}); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, filepath.Join(dir, "planted.json")); err != nil {
		t.Skipf("cannot create a hard link here: %v", err)
	}
	if _, _, err := readRestore(path); !errors.Is(err, errUnsafeRestoreFile) {
		t.Fatalf("readRestore of a file with two hard links = %v, want errUnsafeRestoreFile", err)
	}
}

func TestReadRestoreRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere.json")
	if err := writeRestore(target, []metricEntry{{LUID: luidEth, GUID: guidEth, Metric: 25}}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "restore.json")
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("cannot create a symbolic link without the privilege: %v", err)
	}
	if _, _, err := readRestore(path); !errors.Is(err, errUnsafeRestoreFile) {
		t.Fatalf("readRestore of a symbolic link = %v, want errUnsafeRestoreFile", err)
	}
}

// With the production descriptor restore.json is owned by Administrators. An
// unelevated test cannot create such a file: then the write must fail with
// ERROR_INVALID_OWNER and leave nothing behind.
func TestWriteRestoreOwnedByAdministrators(t *testing.T) {
	productionRestorePolicy(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "restore.json")
	in := []metricEntry{{LUID: luidEth, GUID: guidEth, Metric: 25}}
	err := writeRestore(path, in)
	if err != nil {
		if !errors.Is(err, windows.ERROR_INVALID_OWNER) {
			t.Fatalf("writeRestore unelevated = %v, want ERROR_INVALID_OWNER", err)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Fatalf("failed write left %d files behind", len(entries))
		}
		return
	}
	if owner := fileOwner(t, path); !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		t.Fatalf("restore.json owner = %v, want Administrators", owner)
	}
	out, _, err := readRestore(path)
	if err != nil || len(out) != 1 || out[0] != in[0] {
		t.Fatalf("readRestore = %+v, %v", out, err)
	}
}

func TestAdminRestoreSDDL(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString(adminRestoreSDDL)
	if err != nil {
		t.Fatalf("adminRestoreSDDL does not parse: %v", err)
	}
	owner, _, err := sd.Owner()
	if err != nil || !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		t.Fatalf("owner = %v (%v), want Administrators", owner, err)
	}
	ctl, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if ctl&windows.SE_DACL_PRESENT == 0 || ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("control %#x: want a present, protected DACL", ctl)
	}
}
