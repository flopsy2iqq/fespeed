//go:build windows

package install

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/config"
	"golang.org/x/sys/windows"
)

// elevatedEnv is a temporary data directory for the elevated error file.
type elevatedEnv struct {
	dataDir string
	logs    string
	file    string
	ensured int // calls of ensureDataDir
}

// newElevatedEnv points the elevated error file at a data directory inside
// t.TempDir() that does not exist yet. With trustUser the current user is
// trusted like SYSTEM and Administrators, because an unelevated test cannot
// create directories and files they own; without it the production rule
// applies and everything the test creates is untrusted.
func newElevatedEnv(t *testing.T, trustUser bool) *elevatedEnv {
	t.Helper()
	e := &elevatedEnv{dataDir: filepath.Join(t.TempDir(), "fespeed")}
	e.logs = filepath.Join(e.dataDir, "logs")
	e.file = filepath.Join(e.logs, "elevated.json")
	user, err := windows.StringToSid(currentUserSID(t))
	if err != nil {
		t.Fatal(err)
	}
	oldDir, oldEnsure, oldTrusted := elevatedDataDir, ensureDataDir, trustedSID
	t.Cleanup(func() { elevatedDataDir, ensureDataDir, trustedSID = oldDir, oldEnsure, oldTrusted })
	elevatedDataDir = func() string { return e.dataDir }
	ensureDataDir = func(dir string) error {
		e.ensured++
		return createDirWithSDDL(dir, testDirSDDL(t, "0x1200a9"))
	}
	if trustUser {
		trustedSID = func(sid *windows.SID) bool { return isAdminSID(sid) || sid.Equals(user) }
	}
	return e
}

// testDirSDDL is the data directory layout with the given rights for Users,
// plus full control for the current user so the test can clean up.
func testDirSDDL(t *testing.T, usersRights string) string {
	t.Helper()
	return "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;" + usersRights + ";;;BU)(A;OICI;FA;;;" + currentUserSID(t) + ")"
}

// mkSecureDataDir creates the data directory the way the service lays it out
// (Users may only read) and an inherited logs folder in it.
func (e *elevatedEnv) mkSecureDataDir(t *testing.T, withLogs bool) {
	t.Helper()
	if err := createDirWithSDDL(e.dataDir, testDirSDDL(t, "0x1200a9")); err != nil {
		t.Fatal(err)
	}
	if withLogs {
		if err := os.Mkdir(e.logs, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func writeElevatedRecord(t *testing.T, path, mode, msg string) {
	t.Helper()
	data, err := json.Marshal(elevatedError{Time: time.Now(), Mode: mode, Error: msg})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCheckAdminOnlyDir(t *testing.T) {
	cases := []struct {
		name string
		sddl string
		ok   bool
	}{
		{"service layout", config.DataDirSDDL, true},
		{"created by an elevated administrator", "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", true},
		{"inherited from the service layout", "O:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)", true},
		{"users denied", "O:SYD:P(D;;FW;;;BU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true},
		{"owned by an ordinary user", "O:S-1-5-21-1-2-3-1001D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", false},
		{"owned by users", "O:BUD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", false},
		{"programdata default", "O:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIIOID;GA;;;CO)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)", false},
		{"ordinary user full control", "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)", false},
		{"users add subdirectory", "O:SYD:P(A;OICI;FA;;;SY)(A;;0x4;;;BU)", false},
		{"creator owner inherit-only", "O:SYD:P(A;OICI;FA;;;SY)(A;OICIIO;GA;;;CO)", false},
		{"users conditional write", "O:SYD:P(A;OICI;FA;;;SY)(XA;OICI;FA;;;BU;(WIN://SYSAPPID Contains \"x\"))", false},
		{"null dacl", "O:SYD:NO_ACCESS_CONTROL", false},
		{"no dacl at all", "O:SY", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString(tc.sddl)
			if err != nil {
				t.Fatalf("bad test SDDL: %v", err)
			}
			err = checkAdminOnlyDir(sd, isAdminSID)
			if tc.ok && err != nil {
				t.Fatalf("checkAdminOnlyDir = %v, want ok", err)
			}
			if !tc.ok && !errors.Is(err, ErrInsecureDir) {
				t.Fatalf("checkAdminOnlyDir = %v, want ErrInsecureDir", err)
			}
		})
	}
}

func TestElevatedErrorRoundTrip(t *testing.T) {
	e := newElevatedEnv(t, true)
	before := time.Now().Add(-time.Second)
	if _, ok := LastElevatedError("install", before); ok {
		t.Fatal("no error recorded yet")
	}
	RecordElevatedError("install", errors.New("папка небезопасна"))
	msg, ok := LastElevatedError("install", before)
	if !ok || msg != "папка небезопасна" {
		t.Fatalf("got %q, %v", msg, ok)
	}
	if e.ensured != 1 {
		t.Fatalf("missing data directory created %d times, want once", e.ensured)
	}
	if _, ok := LastElevatedError("start", before); ok {
		t.Fatal("other mode must not match")
	}
	if _, ok := LastElevatedError("install", time.Now().Add(time.Minute)); ok {
		t.Fatal("older record must not match")
	}
	RecordElevatedError("install", nil) // no-op
	if msg, _ := LastElevatedError("install", before); msg != "папка небезопасна" {
		t.Fatalf("nil error overwrote the record: %q", msg)
	}
	RecordElevatedError("start", errors.New("служба не запустилась"))
	if msg, ok := LastElevatedError("start", before); !ok || msg != "служба не запустилась" {
		t.Fatalf("second record: got %q, %v", msg, ok)
	}
	if e.ensured != 1 {
		t.Fatalf("existing data directory was set up again (%d calls)", e.ensured)
	}
	assertOnlyFiles(t, e.logs, "elevated.json")
}

// recordRefused records an error, which must write nothing, and checks why
// the write is refused.
func (e *elevatedEnv) recordRefused(t *testing.T, want error) {
	t.Helper()
	RecordElevatedError("install", errors.New("x"))
	if err := writeElevatedError([]byte("{}")); !errors.Is(err, want) {
		t.Fatalf("write error = %v, want %v", err, want)
	}
	if e.ensured != 0 {
		t.Fatal("an existing data directory must be left to the service")
	}
}

// readRefused checks that the GUI side refuses the record, and why.
func readRefused(t *testing.T, want error) {
	t.Helper()
	if msg, ok := LastElevatedError("install", time.Now().Add(-time.Minute)); ok {
		t.Fatalf("read a planted record: %q", msg)
	}
	if _, err := readElevatedError(); !errors.Is(err, want) {
		t.Fatalf("read error = %v, want %v", err, want)
	}
}

func TestRecordElevatedErrorDoesNotFollowLogsJunction(t *testing.T) {
	e := newElevatedEnv(t, true)
	e.mkSecureDataDir(t, false)
	outside := t.TempDir() // trusted by the test: only the link makes it unsafe
	mklinkJunction(t, e.logs, outside)

	e.recordRefused(t, ErrInsecureDir)

	assertOnlyFiles(t, outside)
}

func TestRecordElevatedErrorDoesNotFollowDataDirJunction(t *testing.T) {
	e := newElevatedEnv(t, true)
	outside := t.TempDir()
	mklinkJunction(t, e.dataDir, outside)

	e.recordRefused(t, ErrInsecureDir)

	assertOnlyFiles(t, outside)
}

func TestRecordElevatedErrorSkipsDataDirUsersCanWrite(t *testing.T) {
	e := newElevatedEnv(t, true)
	if err := createDirWithSDDL(e.dataDir, testDirSDDL(t, "FA")); err != nil {
		t.Fatal(err)
	}

	e.recordRefused(t, ErrInsecureDir)

	assertOnlyFiles(t, e.dataDir)
}

func TestRecordElevatedErrorSkipsDataDirOfOrdinaryUser(t *testing.T) {
	skipIfElevated(t)
	e := newElevatedEnv(t, false)
	e.mkSecureDataDir(t, false) // owned by the current, ordinary user

	e.recordRefused(t, ErrInsecureDir)

	assertOnlyFiles(t, e.dataDir)
}

func TestRecordElevatedErrorWithoutAdminRightsWritesNothing(t *testing.T) {
	skipIfElevated(t)
	e := newElevatedEnv(t, false)
	ensureDataDir = config.EnsureSecureDataDir // cannot make SYSTEM or Administrators the owner

	RecordElevatedError("install", errors.New("x"))

	if _, err := os.Lstat(e.dataDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("data directory exists after a write without administrator rights: %v", err)
	}
}

func TestRecordElevatedErrorNeverWritesThroughAPlantedTempFile(t *testing.T) {
	e := newElevatedEnv(t, true)
	e.mkSecureDataDir(t, true)
	victim := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A hard link at the temporary name an earlier version used.
	if err := os.Link(victim, e.file+".tmp"); err != nil {
		t.Fatal(err)
	}

	RecordElevatedError("install", errors.New("x"))

	if b, err := os.ReadFile(victim); err != nil || string(b) != "keep" {
		t.Fatalf("a planted file was written through: %q %v", b, err)
	}
	if _, ok := LastElevatedError("install", time.Now().Add(-time.Minute)); !ok {
		t.Fatal("the record was not written")
	}
}

func TestLastElevatedErrorRejectsHardLink(t *testing.T) {
	e := newElevatedEnv(t, true)
	e.mkSecureDataDir(t, true)
	other := filepath.Join(t.TempDir(), "other.json")
	writeElevatedRecord(t, other, "install", "planted")
	if err := os.Link(other, e.file); err != nil {
		t.Fatal(err)
	}
	readRefused(t, errUnsafeFile)
}

func TestLastElevatedErrorRejectsSymlink(t *testing.T) {
	e := newElevatedEnv(t, true)
	e.mkSecureDataDir(t, true)
	other := filepath.Join(t.TempDir(), "other.json")
	writeElevatedRecord(t, other, "install", "planted")
	if err := os.Symlink(other, e.file); err != nil {
		t.Skipf("cannot create a symbolic link: %v", err)
	}
	readRefused(t, errUnsafeFile)
}

// TestLastElevatedErrorRejectsReparsePoint covers the reparse point check of
// the file itself without the symbolic link privilege: a junction is a
// reparse point too.
func TestLastElevatedErrorRejectsReparsePoint(t *testing.T) {
	e := newElevatedEnv(t, true)
	e.mkSecureDataDir(t, true)
	mklinkJunction(t, e.file, t.TempDir())
	readRefused(t, errUnsafeFile)
}

func TestLastElevatedErrorDoesNotFollowLogsJunction(t *testing.T) {
	e := newElevatedEnv(t, true)
	e.mkSecureDataDir(t, false)
	outside := t.TempDir()
	writeElevatedRecord(t, filepath.Join(outside, "elevated.json"), "install", "planted")
	mklinkJunction(t, e.logs, outside)
	readRefused(t, ErrInsecureDir)
}

func TestLastElevatedErrorRejectsFilesOfOrdinaryUser(t *testing.T) {
	skipIfElevated(t)
	e := newElevatedEnv(t, false)
	e.mkSecureDataDir(t, true)
	writeElevatedRecord(t, e.file, "install", "planted")
	readRefused(t, ErrInsecureDir)
}

// TestReadTrustedFileChecksOwner covers the file's own owner check, which a
// directory check in front of it would hide.
func TestReadTrustedFileChecksOwner(t *testing.T) {
	skipIfElevated(t)
	p := filepath.Join(t.TempDir(), "elevated.json")
	writeElevatedRecord(t, p, "install", "planted")
	if _, err := readTrustedFile(p, maxElevatedRecord); !errors.Is(err, errUnsafeFile) {
		t.Fatalf("read a file owned by an ordinary user: err = %v", err)
	}
	newElevatedEnv(t, true) // now the current user is trusted
	if _, err := readTrustedFile(p, maxElevatedRecord); err != nil {
		t.Fatalf("trusted owner: %v", err)
	}
}

func TestReadTrustedFileLimit(t *testing.T) {
	newElevatedEnv(t, true)
	p := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(p, make([]byte, 11), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readTrustedFile(p, 10); err == nil {
		t.Fatal("read a file over the limit")
	}
	if b, err := readTrustedFile(p, 11); err != nil || len(b) != 11 {
		t.Fatalf("file at the limit: %d bytes, %v", len(b), err)
	}
}
