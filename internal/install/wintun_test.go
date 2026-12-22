package install

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// pinnedWintunSHA256 is the published hash of wintun.dll 0.14.1 (amd64).
const pinnedWintunSHA256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"

func requireAMD64(t *testing.T) {
	t.Helper()
	if runtime.GOARCH != "amd64" {
		t.Skip("the embedded wintun.dll is amd64 only")
	}
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestEmbeddedWintunMatchesPinnedHash(t *testing.T) {
	sum := sha256.Sum256(wintunDLL)
	if got := hex.EncodeToString(sum[:]); got != pinnedWintunSHA256 {
		t.Fatalf("embedded wintun.dll sha256 = %s, want %s", got, pinnedWintunSHA256)
	}
	if wintunSHA256 != pinnedWintunSHA256 {
		t.Fatalf("wintunSHA256 = %s, want %s", wintunSHA256, pinnedWintunSHA256)
	}
}

func TestEnsureWintunWritesDLL(t *testing.T) {
	requireAMD64(t)
	dir := t.TempDir()
	if err := EnsureWintun(dir); err != nil {
		t.Fatalf("EnsureWintun: %v", err)
	}
	if got := fileSHA256(t, filepath.Join(dir, WintunFileName)); got != pinnedWintunSHA256 {
		t.Fatalf("written dll sha256 = %s", got)
	}
	assertOnlyFiles(t, dir, WintunFileName)
}

func TestEnsureWintunIsIdempotent(t *testing.T) {
	requireAMD64(t)
	dir := t.TempDir()
	path := filepath.Join(dir, WintunFileName)
	if err := EnsureWintun(dir); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if err := EnsureWintun(dir); err != nil {
		t.Fatalf("second EnsureWintun: %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !st.ModTime().Equal(old) {
		t.Fatalf("a correct dll was rewritten (mtime %v)", st.ModTime())
	}
	assertOnlyFiles(t, dir, WintunFileName)
}

func TestEnsureWintunRepairsCorruptedFile(t *testing.T) {
	requireAMD64(t)
	for name, content := range map[string][]byte{
		"garbage":   []byte("not a dll"),
		"truncated": wintunDLL[:len(wintunDLL)/2],
		"empty":     {},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, WintunFileName)
			if err := os.WriteFile(path, content, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := EnsureWintun(dir); err != nil {
				t.Fatalf("EnsureWintun: %v", err)
			}
			if got := fileSHA256(t, path); got != pinnedWintunSHA256 {
				t.Fatalf("dll not repaired, sha256 = %s", got)
			}
			assertOnlyFiles(t, dir, WintunFileName)
		})
	}
}

func TestEnsureWintunReplacesSymlink(t *testing.T) {
	requireAMD64(t)
	dir := t.TempDir()
	// The link points at a file with the right content outside dir; it must
	// still be replaced by a regular file.
	outside := filepath.Join(t.TempDir(), "real.dll")
	if err := os.WriteFile(outside, wintunDLL, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, WintunFileName)
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if err := EnsureWintun(dir); err != nil {
		t.Fatalf("EnsureWintun: %v", err)
	}
	st, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Mode().IsRegular() {
		t.Fatalf("wintun.dll is still not a regular file: %v", st.Mode())
	}
	if got := fileSHA256(t, link); got != pinnedWintunSHA256 {
		t.Fatalf("sha256 = %s", got)
	}
}

func TestEnsureWintunMissingDirFails(t *testing.T) {
	requireAMD64(t)
	dir := filepath.Join(t.TempDir(), "missing")
	if err := EnsureWintun(dir); err == nil {
		t.Fatal("EnsureWintun created a file in a missing directory")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("EnsureWintun created the directory: %v", err)
	}
}

func TestWriteFileReplaceOverwrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.bin")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileReplace(path, strings.NewReader("new content")); err != nil {
		t.Fatalf("writeFileReplace: %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "new content" {
		t.Fatalf("content = %q, %v", b, err)
	}
	assertOnlyFiles(t, dir, "x.bin")
}

func TestCleanupOldRemovesOnlyOldFiles(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"fespeed.exe.old", "wintun.dll.old", "fespeed.exe.123.old", "keep.txt", "fespeed.exe"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	CleanupOld(dir)
	assertOnlyFiles(t, dir, "fespeed.exe", "keep.txt")
}

func TestStateString(t *testing.T) {
	want := map[State]string{
		NotInstalled: "not-installed",
		Stopped:      "stopped",
		StartPending: "start-pending",
		StopPending:  "stop-pending",
		Running:      "running",
		Unknown:      "unknown",
		State(99):    "unknown",
	}
	for s, w := range want {
		if got := s.String(); got != w {
			t.Errorf("State(%d).String() = %q, want %q", int(s), got, w)
		}
	}
}

func TestStateFromSCM(t *testing.T) {
	cases := map[uint32]State{
		1: Stopped,      // SERVICE_STOPPED
		2: StartPending, // SERVICE_START_PENDING
		3: StopPending,  // SERVICE_STOP_PENDING
		4: Running,      // SERVICE_RUNNING
		5: Unknown,      // SERVICE_CONTINUE_PENDING
		6: Unknown,      // SERVICE_PAUSE_PENDING
		7: Unknown,      // SERVICE_PAUSED
		0: Unknown,
	}
	for in, want := range cases {
		if got := stateFromSCM(in); got != want {
			t.Errorf("stateFromSCM(%d) = %v, want %v", in, got, want)
		}
	}
}

func assertOnlyFiles(t *testing.T, dir string, names ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[n] = true
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if len(got) != len(names) {
		t.Fatalf("dir holds %v, want exactly %v", got, names)
	}
	for _, n := range got {
		if !want[n] {
			t.Fatalf("dir holds %v, want exactly %v", got, names)
		}
	}
}
