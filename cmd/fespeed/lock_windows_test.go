//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var lockSeq atomic.Int64

// testLockName returns a fresh name in the Global namespace, the one the
// production lock uses.
func testLockName() string {
	return fmt.Sprintf(`Global\fespeed.test.%d.%d.%d`, os.Getpid(), time.Now().UnixNano(), lockSeq.Add(1))
}

// useTestLock points the package at a private run lock for one test.
func useTestLock(t *testing.T) string {
	t.Helper()
	name := testLockName()
	old := runLockName
	runLockName = name
	t.Cleanup(func() { runLockName = old })
	return name
}

// holdLock keeps the lock named name open the way another fespeed process
// would, until the test ends or the returned function is called.
func holdLock(t *testing.T, name string) (drop func()) {
	t.Helper()
	h, existed, err := openLock(name, runLockSDDL)
	if err != nil || existed || h == 0 {
		t.Fatalf("openLock(%s) = %v, existed %v, err %v", name, h, existed, err)
	}
	var done atomic.Bool
	drop = func() {
		if done.CompareAndSwap(false, true) {
			_ = windows.CloseHandle(h)
		}
	}
	t.Cleanup(drop)
	return drop
}

func isHeld(t *testing.T, name string) bool {
	t.Helper()
	held, err := lockHeld(name)
	if err != nil {
		t.Fatalf("lockHeld: %v", err)
	}
	return held
}

func TestRunLockProductionValues(t *testing.T) {
	if runLockName != `Global\fespeed.run` {
		t.Fatalf("runLockName = %q: the console, start and install must share one Global name", runLockName)
	}
	sd, err := windows.SecurityDescriptorFromString(runLockSDDL)
	if err != nil {
		t.Fatalf("runLockSDDL does not parse: %v", err)
	}
	checkAdminOnlyDACL(t, sd)
}

// TestLockObjectHasAdminOnlyDACL checks the security descriptor the system
// actually gave the object, not only the SDDL constant.
func TestLockObjectHasAdminOnlyDACL(t *testing.T) {
	name := testLockName()
	l, err := acquireLock(name)
	if err != nil {
		t.Fatalf("acquireLock: %v", err)
	}
	defer l.release()
	p, _ := windows.UTF16PtrFromString(name)
	// The owner may always read the security descriptor.
	h, err := windows.OpenMutex(windows.READ_CONTROL, false, p)
	if err != nil {
		t.Fatalf("OpenMutex(READ_CONTROL): %v", err)
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetSecurityInfo: %v", err)
	}
	checkAdminOnlyDACL(t, sd)
}

// checkAdminOnlyDACL requires a protected DACL with full access for SYSTEM
// and administrators and no other entry.
func checkAdminOnlyDACL(t *testing.T, sd *windows.SECURITY_DESCRIPTOR) {
	t.Helper()
	ctl, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Errorf("DACL is not protected (%s)", sd)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("DACL: %v (%s)", err, sd)
	}
	sy, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	ba, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	const mutexAllAccess = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1 // MUTEX_ALL_ACCESS
	var gotSY, gotBA bool
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Errorf("ACE %d for %s has type %d, want an allow entry", i, sid, ace.Header.AceType)
		}
		if ace.Mask != windows.GENERIC_ALL && ace.Mask&mutexAllAccess != mutexAllAccess {
			t.Errorf("ACE %d for %s grants %#x, want full access", i, sid, ace.Mask)
		}
		switch {
		case sid.Equals(sy):
			gotSY = true
		case sid.Equals(ba):
			gotBA = true
		default:
			t.Errorf("ACE %d grants access to %s; only SYSTEM and administrators may open the lock (%s)", i, sid, sd)
		}
	}
	if !gotSY || !gotBA {
		t.Errorf("SYSTEM %v, administrators %v: both need access (%s)", gotSY, gotBA, sd)
	}
}

func TestAcquireLockIsExclusive(t *testing.T) {
	name := testLockName()
	if isHeld(t, name) {
		t.Fatal("a fresh lock is held")
	}
	first, err := acquireLock(name)
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	if !isHeld(t, name) {
		t.Fatal("an acquired lock is not held")
	}
	if second, err := acquireLock(name); !errors.Is(err, errLockHeld) {
		second.release()
		t.Fatalf("second acquire = %v, want errLockHeld", err)
	}
	first.release()
	first.release() // idempotent
	if isHeld(t, name) {
		t.Fatal("a released lock is still held")
	}
	again, err := acquireLock(name)
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	again.release()
}

// TestOpenLockExistingObject covers both answers the lock of another fespeed
// process can give: a handle with ERROR_ALREADY_EXISTS (elevated processes
// open each other's object) and ERROR_ACCESS_DENIED (a process the DACL does
// not admit). Both mean "held".
func TestOpenLockExistingObject(t *testing.T) {
	t.Run("already exists", func(t *testing.T) {
		name := testLockName()
		const everyone = "D:P(A;;GA;;;WD)"
		h1, existed, err := openLock(name, everyone)
		if err != nil || existed || h1 == 0 {
			t.Fatalf("first openLock = %v, existed %v, err %v", h1, existed, err)
		}
		defer windows.CloseHandle(h1)
		h2, existed, err := openLock(name, everyone)
		if err != nil || !existed || h2 == 0 {
			t.Fatalf("second openLock = %v, existed %v, err %v; want a handle to the existing object", h2, existed, err)
		}
		_ = windows.CloseHandle(h2)
		if _, err := acquireLock(name); !errors.Is(err, errLockHeld) {
			t.Fatalf("acquireLock = %v, want errLockHeld", err)
		}
	})
	t.Run("access denied", func(t *testing.T) {
		name := testLockName()
		// Nobody is admitted, so only the creator holds a handle.
		const nobody = "D:P"
		h1, existed, err := openLock(name, nobody)
		if err != nil || existed || h1 == 0 {
			t.Fatalf("first openLock = %v, existed %v, err %v", h1, existed, err)
		}
		defer windows.CloseHandle(h1)
		h2, existed, err := openLock(name, nobody)
		if err != nil || !existed || h2 != 0 {
			t.Fatalf("second openLock = %v, existed %v, err %v; want held without a handle", h2, existed, err)
		}
		if !isHeld(t, name) {
			t.Fatal("lockHeld must report a lock it may not open as held")
		}
		if _, err := acquireLock(name); !errors.Is(err, errLockHeld) {
			t.Fatalf("acquireLock = %v, want errLockHeld", err)
		}
	})
}

// TestLockHeldRejectsOtherObject: a different object under the lock's name
// is an error, so the callers refuse instead of assuming the lock is free.
func TestLockHeldRejectsOtherObject(t *testing.T) {
	name := testLockName()
	p, _ := windows.UTF16PtrFromString(name)
	ev, err := windows.CreateEvent(nil, 0, 0, p)
	if err != nil {
		t.Fatalf("CreateEvent: %v", err)
	}
	defer windows.CloseHandle(ev)
	if held, err := lockHeld(name); err == nil && !held {
		t.Fatal("lockHeld reports a name taken by an event as free")
	}
	if l, err := acquireLock(name); err == nil {
		l.release()
		t.Fatal("acquireLock succeeded on a name taken by an event")
	}
}
