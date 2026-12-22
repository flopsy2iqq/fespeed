//go:build windows

package main

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The run lock marks a "fespeed run" console on this machine. The console
// and the service both create the TUN adapter with the same fixed GUID, and
// the cleanup at engine start deletes the capture routes of that adapter and
// resets the multicast routes, so a second engine silently takes the
// interception of the running one away. "run" holds this lock for its whole
// life and refuses to start while it is held or the service is active;
// "start" and "install" refuse to start the service while it is held.
//
// The lock is a named mutex used only for its existence: it is held while a
// process keeps a handle to it open, and the system closes that handle when
// the process ends, also after a crash. Mutex ownership (wait and
// ReleaseMutex) is never used, because a mutex belongs to an OS thread and
// goroutines move between threads.
//
// These checks only give a clear message before anything is touched. A
// service started by the service manager itself (automatic start, recovery
// restart) does not pass through them; the engine has to keep its hands off
// the adapter of another instance on its own.

// runLockName is in the Global namespace, the one shared by the service
// (session 0), an elevated "start" or "install" and a console in any user
// session. It is a variable so tests can use names of their own.
var runLockName = `Global\fespeed.run`

// runLockSDDL gives SYSTEM and administrators full access and nobody else
// any, so every elevated fespeed process can open the object. An ordinary
// user who creates the name first can only make "run", "start" and
// "install" refuse.
const runLockSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

// errLockHeld means that another process holds the lock.
var errLockHeld = errors.New("the lock is held by another process")

// openLock opens the lock object named name, creating it with the security
// descriptor sddl when no process has it open. existed reports that another
// process already had it open; h is then an open handle to that object, or 0
// when its security descriptor denies this process access. The handle asks
// for SYNCHRONIZE only, the least access that opens the object, and is not
// inheritable, so a child process never keeps the lock alive. An object of
// another type under the same name is an error.
func openLock(name, sddl string) (h windows.Handle, existed bool, err error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return 0, false, fmt.Errorf("lock: security descriptor: %w", err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, false, fmt.Errorf("lock: name %q: %w", name, err)
	}
	h, err = windows.CreateMutexEx(sa, p, 0, windows.SYNCHRONIZE)
	switch {
	case err == nil:
		return h, false, nil
	case errors.Is(err, windows.ERROR_ALREADY_EXISTS):
		return h, true, nil
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return 0, true, nil
	}
	return 0, false, fmt.Errorf("lock %s: %w", name, err)
}

// heldLock is a lock this process holds.
type heldLock struct {
	h windows.Handle
}

// acquireLock takes the lock named name. It returns errLockHeld when another
// process holds it.
func acquireLock(name string) (*heldLock, error) {
	h, existed, err := openLock(name, runLockSDDL)
	if err != nil {
		return nil, err
	}
	if existed {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		return nil, errLockHeld
	}
	return &heldLock{h: h}, nil
}

// release gives the lock up. It may be called more than once and on nil.
func (l *heldLock) release() {
	if l == nil || l.h == 0 {
		return
	}
	_ = windows.CloseHandle(l.h)
	l.h = 0
}

// lockHeld reports whether some process holds the lock named name, without
// taking it.
func lockHeld(name string) (bool, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false, fmt.Errorf("lock: name %q: %w", name, err)
	}
	h, err := windows.OpenMutex(windows.SYNCHRONIZE, false, p)
	switch {
	case err == nil:
		_ = windows.CloseHandle(h)
		return true, nil
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND):
		return false, nil
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return true, nil
	}
	return false, fmt.Errorf("lock %s: %w", name, err)
}
