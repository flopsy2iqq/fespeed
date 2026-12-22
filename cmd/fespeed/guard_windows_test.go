//go:build windows

package main

import (
	"errors"
	"slices"
	"testing"

	"github.com/flopsy2iqq/fespeed/internal/install"
)

// fakeService replaces the service control calls for one test.
type fakeService struct {
	state install.State
	qerr  error
	calls []string
}

func useFakeService(t *testing.T, st install.State) *fakeService {
	t.Helper()
	f := &fakeService{state: st}
	oldQ, oldStop, oldStart, oldInstall, oldSecure := queryService, stopService, startService, installService, secureDataDir
	secureDataDir = func() error { return nil }
	queryService = func() (install.State, uint32, error) {
		f.calls = append(f.calls, "query")
		return f.state, 0, f.qerr
	}
	stopService = func() error {
		f.calls = append(f.calls, "stop")
		f.state = install.Stopped
		return nil
	}
	startService = func() error {
		f.calls = append(f.calls, "start")
		f.state = install.Running
		return nil
	}
	installService = func(string) error {
		f.calls = append(f.calls, "install")
		f.state = install.Running
		return nil
	}
	t.Cleanup(func() {
		queryService, stopService, startService, installService, secureDataDir = oldQ, oldStop, oldStart, oldInstall, oldSecure
	})
	return f
}

func (f *fakeService) did(op string) bool { return slices.Contains(f.calls, op) }

// The live check of spec 14 (fespeed.exe run --for 60s) next to a running
// service must not start a second engine: its cleanup would delete the
// service's capture routes.
func TestLockRunRefusesWhileServiceActive(t *testing.T) {
	name := useTestLock(t)
	for _, st := range []install.State{install.StartPending, install.Running, install.StopPending} {
		useFakeService(t, st)
		l, err := lockRun()
		if !errors.Is(err, errServiceActive) {
			l.release()
			t.Fatalf("service %v: lockRun = %v, want errServiceActive", st, err)
		}
		if isHeld(t, name) {
			t.Fatalf("service %v: the refused run kept the lock", st)
		}
	}
}

func TestLockRunRefusesSecondRun(t *testing.T) {
	name := useTestLock(t)
	holdLock(t, name) // another run console
	useFakeService(t, install.Stopped)

	l, err := lockRun()
	if !errors.Is(err, errRunActive) {
		l.release()
		t.Fatalf("lockRun = %v, want errRunActive", err)
	}
}

func TestLockRunTakesLock(t *testing.T) {
	name := useTestLock(t)
	for _, st := range []install.State{install.NotInstalled, install.Stopped} {
		useFakeService(t, st)
		l, err := lockRun()
		if err != nil {
			t.Fatalf("service %v: lockRun: %v", st, err)
		}
		if !isHeld(t, name) {
			t.Fatalf("service %v: run does not hold the lock", st)
		}
		// The service is refused while run holds the lock.
		if err := startOrRestart(); !errors.Is(err, errRunActive) {
			t.Fatalf("service %v: startOrRestart next to run = %v, want errRunActive", st, err)
		}
		l.release()
		if isHeld(t, name) {
			t.Fatalf("service %v: lock still held after release", st)
		}
	}
}

// When the service manager cannot be asked, the lock still decides.
func TestLockRunWithoutServiceState(t *testing.T) {
	name := useTestLock(t)
	f := useFakeService(t, install.Unknown)
	f.qerr = errors.New("no service manager")
	l, err := lockRun()
	if err != nil {
		t.Fatalf("lockRun: %v", err)
	}
	defer l.release()
	if !isHeld(t, name) {
		t.Fatal("run does not hold the lock")
	}
}

// Starting the service while a run console is active (fespeed start, also
// from the window through UAC) would delete the console's capture routes.
func TestStartRefusesWhileRunActive(t *testing.T) {
	for _, st := range []install.State{install.Stopped, install.Running} {
		name := useTestLock(t)
		drop := holdLock(t, name) // the run console
		f := useFakeService(t, st)
		if err := startOrRestart(); !errors.Is(err, errRunActive) {
			t.Fatalf("service %v: startOrRestart = %v, want errRunActive", st, err)
		}
		if f.did("start") || f.did("stop") {
			t.Fatalf("service %v: calls %v, want none that change the service", st, f.calls)
		}
		drop()
	}
}

func TestStartStartsStoppedService(t *testing.T) {
	useTestLock(t)
	f := useFakeService(t, install.Stopped)
	if err := startOrRestart(); err != nil {
		t.Fatalf("startOrRestart: %v", err)
	}
	if !f.did("start") || f.did("stop") {
		t.Fatalf("calls %v, want a start only", f.calls)
	}
}

// Restarting an unresponsive service still works without a run console.
func TestStartRestartsRunningService(t *testing.T) {
	useTestLock(t)
	f := useFakeService(t, install.Running)
	if err := startOrRestart(); err != nil {
		t.Fatalf("startOrRestart: %v", err)
	}
	stop, start := slices.Index(f.calls, "stop"), slices.Index(f.calls, "start")
	if stop < 0 || start < stop {
		t.Fatalf("calls %v, want stop then start", f.calls)
	}
}

// install also starts the service.
func TestInstallRefusesWhileRunActive(t *testing.T) {
	name := useTestLock(t)
	holdLock(t, name) // the run console
	f := useFakeService(t, install.NotInstalled)
	if err := installOrUpdate(`C:\fespeed.exe`); !errors.Is(err, errRunActive) {
		t.Fatalf("installOrUpdate = %v, want errRunActive", err)
	}
	if f.did("install") {
		t.Fatal("installed (and started) the service next to a run console")
	}
}

func TestInstallWithoutRun(t *testing.T) {
	useTestLock(t)
	f := useFakeService(t, install.Running)
	if err := installOrUpdate(`C:\fespeed.exe`); err != nil {
		t.Fatalf("installOrUpdate: %v", err)
	}
	if !f.did("install") {
		t.Fatalf("calls %v, want install", f.calls)
	}
}
