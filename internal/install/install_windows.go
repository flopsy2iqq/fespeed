//go:build windows

package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/setuplock"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	exeName = "fespeed.exe"

	stopTimeout  = 15 * time.Second
	startTimeout = 15 * time.Second
	pollInterval = 200 * time.Millisecond
	// markedForDeleteWait bounds the wait for a service deleted earlier to go
	// away before it is registered again.
	markedForDeleteWait = 10 * time.Second
	// A stopped service process may hold its files for a moment, so removing
	// the install directory is retried.
	removeAttempts   = 10
	removeRetryDelay = 300 * time.Millisecond

	recoveryResetSeconds = 3600

	serviceDescription = "Объединяет кабельный и мобильный интернет: распределяет соединения по выбранным источникам."
)

var serviceDependencies = []string{"BFE", "Nsi", "Tcpip"}

// ErrNotInstalled is returned by Start and Stop when the service does not
// exist.
var ErrNotInstalled = errors.New("install: the fespeed service is not installed")

// InstallDir returns %ProgramFiles%\fespeed.
func InstallDir() string {
	pf, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil || pf == "" {
		pf = os.Getenv("ProgramFiles")
	}
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "fespeed")
}

// QueryState returns the state and process id of the service. It needs no
// administrator rights (SC_MANAGER_CONNECT + SERVICE_QUERY_STATUS). A missing
// service is NotInstalled without an error.
func QueryState() (State, uint32, error) {
	return queryState(model.ServiceName)
}

func queryState(name string) (State, uint32, error) {
	h, err := openService(name, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, ErrNotInstalled) {
		return NotInstalled, 0, nil
	}
	if err != nil {
		return Unknown, 0, err
	}
	defer h.close()
	st, err := h.Query()
	if err != nil {
		return Unknown, 0, fmt.Errorf("install: query service %s: %w", name, err)
	}
	return stateFromSCM(uint32(st.State)), st.ProcessId, nil
}

// Start starts the installed service and waits up to 15 s for it to leave
// START_PENDING. It needs administrator rights.
func Start() error {
	return startService(model.ServiceName)
}

// Stop stops the service and waits up to 15 s for SERVICE_STOPPED. It needs
// administrator rights.
func Stop() error {
	return stopService(model.ServiceName)
}

func startService(name string) error {
	h, err := openService(name, windows.SERVICE_START|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer h.close()
	return startAndWait(h.Service)
}

func stopService(name string) error {
	h, err := openService(name, windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	defer h.close()
	return stopAndWait(h.Service, stopTimeout)
}

// Install installs or updates the service (spec 10). It needs administrator
// rights. Steps: stop a running service, prepare InstallDir() (created
// admin-only when missing; refused when ordinary users can write to it or it
// is a link), copy srcExe there as fespeed.exe (a locked file is renamed to
// fespeed.exe.old), unpack wintun.dll, create or update the service
// (`"<dir>\fespeed.exe" svc`, automatic start, dependencies BFE, Nsi, Tcpip,
// restart after 2 s and 30 s, then nothing, failure count reset after 1 h,
// also on non-crash failures) and start it.
func Install(srcExe string) error {
	src, err := filepath.Abs(srcExe)
	if err != nil {
		return fmt.Errorf("install: resolve %s: %w", srcExe, err)
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("install: connect to the service manager (administrator rights required): %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(model.ServiceName)
	switch {
	case err == nil:
		err = stopAndWait(s, stopTimeout)
		s.Close()
		if err != nil {
			return err
		}
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
	default:
		return fmt.Errorf("install: open service: %w", err)
	}

	dir := InstallDir()
	if err := prepareInstallDir(dir); err != nil {
		return err
	}
	CleanupOld(dir)
	exe := filepath.Join(dir, exeName)
	if err := copyExe(src, exe); err != nil {
		return err
	}
	if err := SetupWintun(dir); err != nil {
		return err
	}
	s, err = configureService(m, exe)
	if err != nil {
		return err
	}
	defer s.Close()
	return startAndWait(s)
}

// SetupWintun is EnsureWintun while no other fespeed process sets up the
// driver.
func SetupWintun(dir string) error {
	return setuplock.Do(func() error { return EnsureWintun(dir) })
}

// Uninstall stops and deletes the service and removes InstallDir(). Files
// that are still in use are scheduled for deletion at the next reboot. It
// needs administrator rights. Turning interception off and restoring metrics
// are the caller's job. The Wintun driver stays: other VPN programs use the
// same driver package.
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("install: connect to the service manager (administrator rights required): %w", err)
	}
	defer m.Disconnect()

	var errs []error
	s, err := m.OpenService(model.ServiceName)
	switch {
	case err == nil:
		if err := stopAndWait(s, stopTimeout); err != nil {
			errs = append(errs, err)
		}
		if err := s.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
			errs = append(errs, fmt.Errorf("install: delete service: %w", err))
		}
		s.Close()
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
	default:
		return fmt.Errorf("install: open service: %w", err)
	}
	removeDirBestEffort(InstallDir())
	return errors.Join(errs...)
}

// serviceCommand is the service binary path: the quoted exe and the svc mode.
func serviceCommand(exe string) string {
	return `"` + exe + `" svc`
}

func serviceConfig(exe string) mgr.Config {
	return mgr.Config{
		ServiceType:    windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:      mgr.StartAutomatic,
		ErrorControl:   mgr.ErrorNormal,
		BinaryPathName: serviceCommand(exe),
		Dependencies:   append([]string(nil), serviceDependencies...),
		DisplayName:    model.ServiceDisplayName,
		Description:    serviceDescription,
	}
}

// recoveryActions returns the SCM failure actions (spec 11) and the reset
// period in seconds.
func recoveryActions() ([]mgr.RecoveryAction, uint32) {
	return []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 2 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.NoAction},
	}, recoveryResetSeconds
}

// configureService creates the service or updates an existing one and sets
// its recovery actions. A service deleted earlier but still marked for
// deletion is waited for.
func configureService(m *mgr.Mgr, exe string) (*mgr.Service, error) {
	cfg := serviceConfig(exe)
	deadline := time.Now().Add(markedForDeleteWait)
	var (
		s   *mgr.Service
		err error
	)
	for {
		s, err = applyServiceConfig(m, exe, cfg)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) || time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(pollInterval)
	}
	acts, reset := recoveryActions()
	if err := s.SetRecoveryActions(acts, reset); err != nil {
		s.Close()
		return nil, fmt.Errorf("install: set recovery actions: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		s.Close()
		return nil, fmt.Errorf("install: set recovery on non-crash failures: %w", err)
	}
	return s, nil
}

func applyServiceConfig(m *mgr.Mgr, exe string, cfg mgr.Config) (*mgr.Service, error) {
	s, err := m.OpenService(model.ServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		// CreateService quotes the path when it contains spaces.
		s, err = m.CreateService(model.ServiceName, exe, cfg, "svc")
		if err != nil {
			return nil, fmt.Errorf("install: create service: %w", err)
		}
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("install: open service: %w", err)
	}
	if err := s.UpdateConfig(cfg); err != nil {
		s.Close()
		return nil, fmt.Errorf("install: update service: %w", err)
	}
	return s, nil
}

// startAndWait starts s and waits up to startTimeout for it to leave
// START_PENDING. A service still starting after that is not an error.
func startAndWait(s *mgr.Service) error {
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("install: start service: %w", err)
	}
	deadline := time.Now().Add(startTimeout)
	for {
		st, err := s.Query()
		if err != nil {
			return fmt.Errorf("install: query service: %w", err)
		}
		switch st.State {
		case svc.Running:
			return nil
		case svc.Stopped:
			return fmt.Errorf("install: service stopped right after start (exit code %d, service exit code %d)",
				st.Win32ExitCode, st.ServiceSpecificExitCode)
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(pollInterval)
	}
}

// stopAndWait asks s to stop and waits for SERVICE_STOPPED. A service that is
// still starting is stopped once it can accept the request.
func stopAndWait(s *mgr.Service, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	sent := false
	for {
		st, err := s.Query()
		if err != nil {
			return fmt.Errorf("install: query service: %w", err)
		}
		switch st.State {
		case svc.Stopped:
			return nil
		case svc.StopPending, svc.StartPending:
		default:
			if !sent {
				_, err := s.Control(svc.Stop)
				switch {
				case err == nil, errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE):
					sent = true
				case errors.Is(err, windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL):
					// Changing state; ask again on the next poll.
				default:
					return fmt.Errorf("install: stop service: %w", err)
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("install: service did not stop within %v (state %v)", timeout, stateFromSCM(uint32(st.State)))
		}
		time.Sleep(pollInterval)
	}
}

// svcHandle is a service opened with limited rights through a
// SC_MANAGER_CONNECT handle.
type svcHandle struct {
	scm windows.Handle
	*mgr.Service
}

func (h *svcHandle) close() {
	_ = h.Service.Close()
	_ = windows.CloseServiceHandle(h.scm)
}

// openService opens a service with only the given access rights. A missing
// service yields ErrNotInstalled.
func openService(name string, access uint32) (*svcHandle, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, fmt.Errorf("install: open service manager: %w", err)
	}
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		_ = windows.CloseServiceHandle(scm)
		return nil, fmt.Errorf("install: service name %q: %w", name, err)
	}
	h, err := windows.OpenService(scm, p, access)
	if err != nil {
		_ = windows.CloseServiceHandle(scm)
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil, ErrNotInstalled
		}
		return nil, fmt.Errorf("install: open service %s: %w", name, err)
	}
	return &svcHandle{scm: scm, Service: &mgr.Service{Name: name, Handle: h}}, nil
}

// copyExe copies src over dst through a temporary file. It does nothing when
// both name the same file (install run from the install directory).
func copyExe(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("install: open %s: %w", src, err)
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return fmt.Errorf("install: stat %s: %w", src, err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("install: %s is not a regular file", src)
	}
	if dstSt, err := os.Stat(dst); err == nil && os.SameFile(st, dstSt) {
		return nil
	}
	if err := writeFileReplace(dst, in); err != nil {
		return fmt.Errorf("install: copy %s to %s: %w", src, dst, err)
	}
	return nil
}

// removeDirBestEffort deletes dir and everything in it without following
// links out of it. Files that stay locked are scheduled for deletion at the
// next reboot.
func removeDirBestEffort(dir string) {
	st, err := os.Lstat(dir)
	if err != nil {
		return
	}
	if st.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
		_ = os.Remove(dir) // the link only, never its target
		return
	}
	if !st.IsDir() {
		return
	}
	for i := 0; i < removeAttempts; i++ {
		if err := os.RemoveAll(dir); err == nil {
			return
		}
		time.Sleep(removeRetryDelay)
	}
	var left []string
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil {
			left = append(left, p)
		}
		return nil
	})
	// WalkDir lists parents before children; delete children first.
	for i := len(left) - 1; i >= 0; i-- {
		if os.Remove(left[i]) == nil {
			continue
		}
		if p, err := windows.UTF16PtrFromString(left[i]); err == nil {
			_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
		}
	}
}
