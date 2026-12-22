//go:build windows

package config

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func mustSD(t *testing.T, sddl string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(%q): %v", sddl, err)
	}
	return sd
}

func TestDataDirPolicyCheck(t *testing.T) {
	p, err := dataDirPolicy()
	if err != nil {
		t.Fatal(err)
	}
	const acl = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
	tests := []struct {
		name string
		sddl string
		ok   bool
	}{
		{"expected", DataDirSDDL, true},
		{"owner administrators", "O:BAD:P" + acl, true},
		{"aces in another order", "O:SYD:P(A;OICI;0x1200a9;;;BU)(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)", true},
		{"owner users", "O:BUD:P" + acl, false},
		{"owner everyone", "O:WDD:P" + acl, false},
		{"not protected", "O:SYD:" + acl, false},
		{"extra ace", "O:SYD:P" + acl + "(A;OICI;FA;;;WD)", false},
		{"users full access", "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)", false},
		{"missing users ace", "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", false},
		{"deny instead of allow", "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(D;OICI;0x1200a9;;;BU)", false},
		{"no inheritance flags", "O:SYD:P(A;;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", false},
		{"inherited ace", "O:SYD:P(A;OICIID;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", false},
		{"null dacl", "O:SYD:NO_ACCESS_CONTROL", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := p.check(mustSD(t, tt.sddl))
			if tt.ok && err != nil {
				t.Errorf("check(%s) = %v, want ok", tt.sddl, err)
			}
			if !tt.ok && err == nil {
				t.Errorf("check(%s) = nil, want error", tt.sddl)
			}
		})
	}
}

// userPolicy is a policy the current, non-elevated user can satisfy: owner and
// full access for the user's own SID, read-only for BUILTIN\Users.
func userPolicy(t *testing.T) *dirPolicy {
	t.Helper()
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	user := tu.User.Sid.String()
	p, err := newDirPolicy("D:P(A;OICI;FA;;;"+user+")(A;OICI;0x1200a9;;;BU)", user)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var fixedNow = func() time.Time { return time.Unix(1700000000, 0) }

// applyPolicyToLink sets the owner and protected DACL of p on the link at path
// itself, not on its target.
func applyPolicyToLink(t *testing.T, path string, p *dirPolicy) {
	t.Helper()
	sd := mustSD(t, p.createSDDL[0])
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	err = windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil)
	if err != nil {
		t.Fatalf("SetSecurityInfo on %s: %v", path, err)
	}
}

func assertSecureDir(t *testing.T, p *dirPolicy, dir string) {
	t.Helper()
	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatalf("Lstat(%s): %v", dir, err)
	}
	if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeIrregular != 0 {
		t.Fatalf("%s is not a plain directory: mode %v", dir, fi.Mode())
	}
	st, err := inspectDir(dir)
	if err != nil {
		t.Fatalf("inspectDir(%s): %v", dir, err)
	}
	if err := p.check(st.sd); err != nil {
		t.Fatalf("%s has unexpected security: %v (%s)", dir, err, st.sd)
	}
}

func asideEntries(t *testing.T, dir string) []string {
	t.Helper()
	matches, err := filepath.Glob(dir + ".bad-*")
	if err != nil {
		t.Fatal(err)
	}
	return matches
}

func TestEnsureSecureDirCreatesMissing(t *testing.T) {
	p := userPolicy(t)
	dir := filepath.Join(t.TempDir(), "fespeed")
	if err := ensureSecureDir(dir, p, fixedNow); err != nil {
		t.Fatalf("ensureSecureDir() = %v", err)
	}
	assertSecureDir(t, p, dir)
	if got := asideEntries(t, dir); len(got) != 0 {
		t.Errorf("unexpected aside entries %q", got)
	}
}

func TestEnsureSecureDirKeepsSecureDir(t *testing.T) {
	p := userPolicy(t)
	dir := filepath.Join(t.TempDir(), "fespeed")
	if err := ensureSecureDir(dir, p, fixedNow); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "config.json")
	if err := os.WriteFile(marker, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureSecureDir(dir, p, fixedNow); err != nil {
		t.Fatalf("second ensureSecureDir() = %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("secure directory was replaced: %v", err)
	}
	if got := asideEntries(t, dir); len(got) != 0 {
		t.Errorf("unexpected aside entries %q", got)
	}
}

func TestEnsureSecureDirReplacesInsecureDir(t *testing.T) {
	p := userPolicy(t)
	dir := filepath.Join(t.TempDir(), "fespeed")
	if err := os.Mkdir(dir, 0o755); err != nil { // inherited, unprotected DACL
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureSecureDir(dir, p, fixedNow); err != nil {
		t.Fatalf("ensureSecureDir() = %v", err)
	}
	assertSecureDir(t, p, dir)
	if _, err := os.Stat(filepath.Join(dir, "config.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("new directory is not empty (stat err %v)", err)
	}
	aside := dir + ".bad-1700000000"
	if _, err := os.Stat(filepath.Join(aside, "config.json")); err != nil {
		t.Errorf("old directory not moved to %s: %v", aside, err)
	}
}

func TestEnsureSecureDirReplacesJunction(t *testing.T) {
	p := userPolicy(t)
	base := t.TempDir()
	target := filepath.Join(base, "target")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "keep.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "fespeed")
	out, err := exec.Command("cmd", "/c", "mklink", "/J", dir, target).CombinedOutput()
	if err != nil {
		t.Skipf("cannot create junction: %v %s", err, out)
	}
	// Give the junction itself a compliant owner and DACL so that only the
	// reparse-point rule can reject it.
	applyPolicyToLink(t, dir, p)
	if st, err := inspectDir(dir); err != nil || p.check(st.sd) != nil {
		t.Fatalf("junction security not applied: %v", err)
	}
	if err := ensureSecureDir(dir, p, fixedNow); err != nil {
		t.Fatalf("ensureSecureDir() = %v", err)
	}
	assertSecureDir(t, p, dir)
	if _, err := os.Stat(filepath.Join(target, "keep.txt")); err != nil {
		t.Errorf("junction target was touched: %v", err)
	}
	if got := asideEntries(t, dir); len(got) != 1 {
		t.Errorf("aside entries = %q, want the junction", got)
	}
}

func TestEnsureSecureDirReplacesFile(t *testing.T) {
	p := userPolicy(t)
	dir := filepath.Join(t.TempDir(), "fespeed")
	if err := os.WriteFile(dir, []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureSecureDir(dir, p, fixedNow); err != nil {
		t.Fatalf("ensureSecureDir() = %v", err)
	}
	assertSecureDir(t, p, dir)
	if got := asideEntries(t, dir); len(got) != 1 {
		t.Errorf("aside entries = %q, want the old file", got)
	}
}

func TestEnsureSecureDirAsideNameCollision(t *testing.T) {
	p := userPolicy(t)
	dir := filepath.Join(t.TempDir(), "fespeed")
	if err := os.Mkdir(dir+".bad-1700000000", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ensureSecureDir(dir, p, fixedNow); err != nil {
		t.Fatalf("ensureSecureDir() = %v", err)
	}
	assertSecureDir(t, p, dir)
	got := asideEntries(t, dir)
	if len(got) != 2 {
		t.Fatalf("aside entries = %q, want 2", got)
	}
	for _, g := range got {
		if !strings.HasPrefix(filepath.Base(g), "fespeed.bad-1700000000") {
			t.Errorf("unexpected aside name %q", g)
		}
	}
}

// A directory whose security cannot even be read (someone else's) is moved
// aside like any other unsafe one.
func TestEnsureSecureDirReplacesUnreadableDir(t *testing.T) {
	p := userPolicy(t)
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	user := tu.User.Sid.String()
	dir := filepath.Join(t.TempDir(), "fespeed")
	// OWNER RIGHTS denied READ_CONTROL: even the owner cannot read the
	// security descriptor, but may still rename the directory.
	sd := mustSD(t, "O:"+user+"D:P(D;OICI;RC;;;OW)(A;OICI;FA;;;"+user+")")
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.CreateDirectory(name, &sa); err != nil {
		t.Fatal(err)
	}
	if _, err := inspectDir(dir); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("inspectDir(unreadable) = %v, want ERROR_ACCESS_DENIED", err)
	}
	if err := ensureSecureDir(dir, p, fixedNow); err != nil {
		t.Fatalf("ensureSecureDir() = %v", err)
	}
	assertSecureDir(t, p, dir)
	if got := asideEntries(t, dir); len(got) != 1 {
		t.Errorf("aside entries = %q, want the unreadable directory", got)
	}
}

// setAsideBusyWait changes, for one test, how long ensureSecureDir keeps
// trying to move aside an unsafe entry that is in use.
func setAsideBusyWait(t *testing.T, d time.Duration) {
	t.Helper()
	old := asideBusyWait
	asideBusyWait = d
	t.Cleanup(func() { asideBusyWait = old })
}

// openNoShareDelete opens path for reading the way most programs do, without
// FILE_SHARE_DELETE (CREATE_NEW creates a file). While the handle is open,
// neither path nor a directory above it can be renamed. The returned function
// closes the handle; it may be called more than once and also runs when the
// test ends.
func openNoShareDelete(t *testing.T, path string, disposition uint32) (closeHandle func()) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		disposition, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	var once sync.Once
	closeHandle = func() { once.Do(func() { windows.CloseHandle(h) }) }
	t.Cleanup(closeHandle)
	return closeHandle
}

// requireRenameRefused stops the test unless Windows refuses to rename path
// right now, which the test relies on.
func requireRenameRefused(t *testing.T, path string) {
	t.Helper()
	probe := path + ".probe"
	if err := os.Rename(path, probe); err == nil {
		_ = os.Rename(probe, path)
		t.Fatalf("renaming %s succeeded although it is in use", path)
	}
}

// A handle that is let go after a moment, as scanners and indexers do, only
// delays the move aside.
func TestEnsureSecureDirWaitsWhileDirInUse(t *testing.T) {
	setAsideBusyWait(t, 10*time.Second)
	p := userPolicy(t)
	dir := filepath.Join(t.TempDir(), "fespeed")
	if err := os.Mkdir(dir, 0o755); err != nil { // inherited, unprotected DACL
		t.Fatal(err)
	}
	release := openNoShareDelete(t, filepath.Join(dir, "held.txt"), windows.CREATE_NEW)
	requireRenameRefused(t, dir)

	released := make(chan struct{})
	go func() {
		defer close(released)
		time.Sleep(300 * time.Millisecond)
		release()
	}()
	err := ensureSecureDir(dir, p, fixedNow)
	<-released
	if err != nil {
		t.Fatalf("ensureSecureDir() = %v, want the move to succeed once the file is closed", err)
	}
	assertSecureDir(t, p, dir)
	aside := dir + ".bad-1700000000"
	if _, err := os.Stat(filepath.Join(aside, "held.txt")); err != nil {
		t.Errorf("old directory not moved to %s: %v", aside, err)
	}
}

// A directory that stays in use (another signed-in user keeps a file in it
// open) is reported as ErrDataDirInUse and left alone.
func TestEnsureSecureDirReportsDirInUse(t *testing.T) {
	const wait = 500 * time.Millisecond
	setAsideBusyWait(t, wait)
	p := userPolicy(t)
	dir := filepath.Join(t.TempDir(), "fespeed")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	openNoShareDelete(t, filepath.Join(dir, "held.txt"), windows.CREATE_NEW)
	requireRenameRefused(t, dir)

	start := time.Now()
	err := ensureSecureDir(dir, p, fixedNow)
	if !errors.Is(err, ErrDataDirInUse) {
		t.Fatalf("ensureSecureDir() = %v, want ErrDataDirInUse", err)
	}
	t.Logf("error: %v", err)
	if elapsed := time.Since(start); elapsed < wait {
		t.Errorf("gave up after %v, want retries for %v", elapsed, wait)
	}
	if !strings.Contains(err.Error(), dir) {
		t.Errorf("error %q does not name %s", err, dir)
	}
	if _, err := os.Stat(filepath.Join(dir, "held.txt")); err != nil {
		t.Errorf("the directory in use was changed: %v", err)
	}
	if got := asideEntries(t, dir); len(got) != 0 {
		t.Errorf("unexpected aside entries %q", got)
	}
}

// A file planted in place of the directory and held open without
// FILE_SHARE_DELETE cannot be renamed either.
func TestEnsureSecureDirReportsFileInUse(t *testing.T) {
	setAsideBusyWait(t, 300*time.Millisecond)
	p := userPolicy(t)
	dir := filepath.Join(t.TempDir(), "fespeed")
	openNoShareDelete(t, dir, windows.CREATE_NEW)
	requireRenameRefused(t, dir)

	err := ensureSecureDir(dir, p, fixedNow)
	if !errors.Is(err, ErrDataDirInUse) {
		t.Fatalf("ensureSecureDir() = %v, want ErrDataDirInUse", err)
	}
	if fi, err := os.Lstat(dir); err != nil || fi.IsDir() {
		t.Errorf("the planted file was changed: %v %v", fi, err)
	}
}

// A rename refused for lack of rights fails at once and is not reported as
// "in use", although Windows gives the same ERROR_ACCESS_DENIED for both.
func TestEnsureSecureDirRenameDeniedIsNotInUse(t *testing.T) {
	setAsideBusyWait(t, 10*time.Second)
	p := userPolicy(t)
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	user := tu.User.Sid.String()
	mkdirSDDL := func(dir, dacl string) {
		t.Helper()
		dp, err := newDirPolicy(dacl, user)
		if err != nil {
			t.Fatal(err)
		}
		if err := createDir(dir, dp); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}
	grantFull := func(dir string) {
		acl, _, err := mustSD(t, "D:P(A;OICI;FA;;;"+user+")").DACL()
		if err == nil {
			err = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
				windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
				nil, nil, acl, nil)
		}
		if err != nil {
			t.Errorf("restore access to %s: %v", dir, err)
		}
	}
	// The parent grants everything but FILE_DELETE_CHILD and the directory
	// everything but DELETE, so nobody may rename the directory.
	parent := filepath.Join(t.TempDir(), "parent")
	mkdirSDDL(parent, "D:P(A;;0x1f01bf;;;"+user+")")
	dir := filepath.Join(parent, "fespeed")
	mkdirSDDL(dir, "D:P(A;;0x1e01ff;;;"+user+")")
	t.Cleanup(func() { grantFull(dir); grantFull(parent) })

	start := time.Now()
	err = ensureSecureDir(dir, p, fixedNow)
	if err == nil || errors.Is(err, ErrDataDirInUse) {
		t.Fatalf("ensureSecureDir() = %v, want a plain error", err)
	}
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Errorf("ensureSecureDir() = %v, want ERROR_ACCESS_DENIED", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("waited %v for a rename that can never succeed", elapsed)
	}
}

func TestEnsureSecureDataDirNonAdminFails(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("running elevated")
	}
	dir := filepath.Join(t.TempDir(), "fespeed")
	if err := EnsureSecureDataDir(dir); err == nil {
		t.Fatal("EnsureSecureDataDir() as a normal user = nil, want an error (cannot set SYSTEM or Administrators owner)")
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a directory was left behind after the failed attempt (stat err %v)", err)
	}
}
