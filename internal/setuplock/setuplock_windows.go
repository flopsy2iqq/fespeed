package setuplock

import (
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Variables so the tests can use a lock of their own.
var (
	// lockName is in the Global namespace, the one shared by the service
	// (session 0) and an elevated process in any user session.
	lockName = `Global\fespeed-wintun-setup`
	// lockSDDL gives LocalSystem and administrators full access and nobody
	// else any: only they can set up the driver.
	lockSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
	// wait covers one setup of another process: a failing adapter creation
	// takes wintun.dll about 15 s.
	wait = 20 * time.Second
)

// mutexModifyState is MUTEX_MODIFY_STATE, the access ReleaseMutex is
// documented to use.
const mutexModifyState = 0x0001

// Do runs fn while no other process and no other goroutine runs one, and
// returns its error. It returns ErrBusy without running fn when the lock does
// not come free in time. fn must not call Do on another goroutine and wait
// for it.
func Do(fn func() error) error {
	h, err := openMutex(lockName)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	// A Windows mutex belongs to a thread, so the goroutine stays on one from
	// the wait to the release.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := lockMutex(h, wait); err != nil {
		return err
	}
	defer windows.ReleaseMutex(h)
	return fn()
}

func openMutex(name string) (windows.Handle, error) {
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, fmt.Errorf("setuplock: name %q: %w", name, err)
	}
	sd, err := windows.SecurityDescriptorFromString(lockSDDL)
	if err != nil {
		return 0, fmt.Errorf("setuplock: security descriptor: %w", err)
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, err := windows.CreateMutexEx(&sa, name16, 0, windows.SYNCHRONIZE|mutexModifyState)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return 0, fmt.Errorf("setuplock: open %s: %w", name, err)
	}
	return h, nil
}

// lockMutex takes ownership of h for the current thread. An abandoned mutex
// counts as free: its holder died in the middle of a setup, and every step of
// a setup can be repeated.
func lockMutex(h windows.Handle, wait time.Duration) error {
	ev, err := windows.WaitForSingleObject(h, uint32(wait.Milliseconds()))
	switch {
	case err != nil:
		return fmt.Errorf("setuplock: wait: %w", err)
	case ev == windows.WAIT_OBJECT_0, ev == windows.WAIT_ABANDONED:
		return nil
	case ev == uint32(windows.WAIT_TIMEOUT):
		return ErrBusy
	}
	return fmt.Errorf("setuplock: wait returned %#x", ev)
}
