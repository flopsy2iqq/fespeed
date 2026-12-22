package tun

import (
	"errors"
	"fmt"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Only one fespeed process at a time may own the adapter, its capture routes
// and the multicast route metrics. The service and `fespeed run` use the same
// fixed GUID, and Cleanup removes leftovers by that GUID and by metric, so a
// second instance would otherwise delete the capture routes and reset the
// multicast routes of the running one. Cleanup, Open, SetMulticastRoutes and
// ClearMulticastRoutes therefore first claim a machine-wide guard: a named
// mutex. Only its existence matters, never its ownership (Windows mutex
// ownership is per thread, and goroutines move between threads). The
// kernel drops it when the holding process exits or crashes, so a crashed
// instance never blocks the next start.

// instanceName names the guard. It is in the Global namespace so the service
// (session 0) and a console in the user's session see the same object. It is
// a variable so tests can use a private name.
var instanceName = `Global\fespeed-tun`

// instanceSDDL is the guard's DACL: full access for LocalSystem (the
// service) and Administrators (an elevated `fespeed run`), nobody else, not
// inherited.
const instanceSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

// instance is this process's handle to the guard, 0 while it holds none.
var instance struct {
	mu sync.Mutex
	h  windows.Handle
}

// ClaimInstance makes this process the fespeed instance that owns the
// adapter and the routes. It returns nil when the process already holds the
// guard, and ErrOtherInstance when another process holds it. Cleanup, Open
// and the multicast functions call it themselves; the engine may call it
// earlier to fail fast.
func ClaimInstance() error {
	instance.mu.Lock()
	defer instance.mu.Unlock()
	if instance.h != 0 {
		return nil
	}
	h, err := createInstanceGuard(instanceName)
	if err != nil {
		return err
	}
	instance.h = h
	return nil
}

// ReleaseInstance gives the guard up, so another instance can start before
// this process exits. Call it only after the Device is closed and the
// multicast routes are cleared.
func ReleaseInstance() {
	instance.mu.Lock()
	defer instance.mu.Unlock()
	if instance.h != 0 {
		windows.CloseHandle(instance.h)
		instance.h = 0
	}
}

// createInstanceGuard creates the named mutex and returns its handle. An
// existing mutex means another instance holds the guard. So does
// ERROR_ACCESS_DENIED: a guard created by a process this token may not open
// (a foreign DACL, or a higher integrity level) still exists. The handle
// asks for SYNCHRONIZE only, which opens an existing guard whatever its
// integrity label, and it is not inheritable, so a child process never keeps
// the guard alive.
func createInstanceGuard(name string) (windows.Handle, error) {
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, fmt.Errorf("tun: instance guard name: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString(instanceSDDL)
	if err != nil {
		return 0, fmt.Errorf("tun: instance guard SDDL: %w", err)
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, err := windows.CreateMutexEx(&sa, name16, 0, windows.SYNCHRONIZE)
	switch {
	case err == nil:
		return h, nil
	case errors.Is(err, windows.ERROR_ALREADY_EXISTS):
		windows.CloseHandle(h)
		return 0, ErrOtherInstance
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return 0, ErrOtherInstance
	default:
		return 0, fmt.Errorf("tun: create instance guard %s: %w", name, err)
	}
}
