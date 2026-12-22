package tun

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

// namedAdapter is an adapter that tells which call returned it.
type namedAdapter struct {
	fakeAdapter
	from string
}

func (a *namedAdapter) LUID() uint64 { return 1 }

func (a *namedAdapter) StartSession(uint32) (wintun.Session, error) {
	return wintun.Session{}, errors.New("not used")
}

// stubAcquire replaces the calls behind acquireAdapter. guid is the GUID of
// the adapter that openAdapter finds. calls records them in order.
func stubAcquire(t *testing.T, openErr, createErr error, guid windows.GUID) (opened, created *namedAdapter, calls *[]string) {
	t.Helper()
	oldOpen, oldCreate, oldGUID, oldSetup := openAdapter, createAdapter, adapterGUID, withSetup
	t.Cleanup(func() { openAdapter, createAdapter, adapterGUID, withSetup = oldOpen, oldCreate, oldGUID, oldSetup })
	opened, created, calls = &namedAdapter{from: "open"}, &namedAdapter{from: "create"}, new([]string)
	note := func(s string) { *calls = append(*calls, s) }
	withSetup = func(fn func() error) error {
		note("lock")
		defer note("unlock")
		return fn()
	}
	openAdapter = func(name string) (tunAdapter, error) {
		note("open " + name)
		if openErr != nil {
			return nil, openErr
		}
		return opened, nil
	}
	createAdapter = func(name, _ string, id *windows.GUID) (tunAdapter, error) {
		note("create " + name)
		if *id != GUID {
			t.Errorf("created with GUID %v", id)
		}
		if createErr != nil {
			return nil, createErr
		}
		return created, nil
	}
	adapterGUID = func(tunAdapter) (*windows.GUID, error) { return &guid, nil }
	return opened, created, calls
}

func TestAcquireOpensAnExistingAdapter(t *testing.T) {
	opened, _, calls := stubAcquire(t, nil, nil, GUID)
	a, err := acquireAdapter()
	if err != nil || a != tunAdapter(opened) {
		t.Fatalf("acquireAdapter = %v, %v; want the open adapter", a, err)
	}
	if want := []string{"lock", "open fespeed", "unlock"}; !slices.Equal(*calls, want) {
		t.Fatalf("calls %v, want %v", *calls, want)
	}
	if opened.closed.Load() != 0 {
		t.Fatal("the adapter in use was closed")
	}
}

func TestAcquireCreatesTheAdapterWhenThereIsNone(t *testing.T) {
	// ERROR_NOT_FOUND is the usual answer; any other failure to open leaves
	// no usable adapter either.
	for _, openErr := range []error{windows.ERROR_NOT_FOUND, windows.ERROR_DEVICE_NOT_AVAILABLE} {
		_, created, calls := stubAcquire(t, openErr, nil, GUID)
		a, err := acquireAdapter()
		if err != nil || a != tunAdapter(created) {
			t.Fatalf("open: %v: acquireAdapter = %v, %v; want the created adapter", openErr, a, err)
		}
		if want := []string{"lock", "open fespeed", "create fespeed", "unlock"}; !slices.Equal(*calls, want) {
			t.Fatalf("open: %v: calls %v, want %v", openErr, *calls, want)
		}
	}
}

func TestAcquireLeavesAForeignAdapterAlone(t *testing.T) {
	foreign := windows.GUID{Data1: 1}
	opened, created, _ := stubAcquire(t, nil, nil, foreign)
	a, err := acquireAdapter()
	if err != nil || a != tunAdapter(created) {
		t.Fatalf("acquireAdapter = %v, %v; want our own adapter", a, err)
	}
	if opened.closed.Load() != 1 {
		t.Fatalf("the handle of the foreign adapter was closed %d times, want 1", opened.closed.Load())
	}
}

func TestAcquireNamesABrokenDriver(t *testing.T) {
	// Device problem 0x1C with NTSTATUS 0xC0000490 reaches us as ERROR_NO_MATCH.
	stubAcquire(t, windows.ERROR_NOT_FOUND, windows.ERROR_NO_MATCH, GUID)
	if _, err := acquireAdapter(); !errors.Is(err, ErrDriverBroken) || !errors.Is(err, windows.ERROR_NO_MATCH) {
		t.Fatalf("acquireAdapter = %v, want ErrDriverBroken with its cause", err)
	}
	stubAcquire(t, windows.ERROR_NOT_FOUND, windows.ERROR_ACCESS_DENIED, GUID)
	if _, err := acquireAdapter(); err == nil || errors.Is(err, ErrDriverBroken) {
		t.Fatalf("acquireAdapter = %v, want an ordinary error", err)
	}
}

func TestAcquireDoesNothingWithoutTheLock(t *testing.T) {
	_, _, calls := stubAcquire(t, nil, nil, GUID)
	busy := errors.New("busy")
	withSetup = func(func() error) error { return busy }
	if a, err := acquireAdapter(); a != nil || !errors.Is(err, busy) {
		t.Fatalf("acquireAdapter = %v, %v; want the lock's error", a, err)
	}
	if len(*calls) != 0 {
		t.Fatalf("calls without the lock: %v", *calls)
	}
}

// TestNothingRemovesTheSharedDriver guards a rule no unit test can see:
// wintun.Uninstall (WintunDeleteDriver) removes the driver package that WARP,
// Proton VPN and other programs use too, so no code of ours calls it.
func TestNothingRemovesTheSharedDriver(t *testing.T) {
	files := 0
	err := filepath.WalkDir(filepath.Join("..", ".."), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && strings.HasPrefix(d.Name(), ".") && len(d.Name()) > 2 {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		files++
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, bad := range []string{"wintun.Uninstall", `"WintunDeleteDriver"`} {
			if strings.Contains(string(src), bad) {
				t.Errorf("%s uses %s", p, bad)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 50 {
		t.Fatalf("looked at %d files only", files)
	}
}
