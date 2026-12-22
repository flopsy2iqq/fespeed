//go:build windows

// Package svc runs the engine as a Windows service: it wires the engine, the
// IPC pipe and the crash-loop breaker to the service control manager.
package svc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"

	"github.com/flopsy2iqq/fespeed/internal/config"
	"github.com/flopsy2iqq/fespeed/internal/engine"
	"github.com/flopsy2iqq/fespeed/internal/install"
	"github.com/flopsy2iqq/fespeed/internal/ipc"
	"github.com/flopsy2iqq/fespeed/internal/logging"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

const (
	// stopTimeout bounds the teardown after SCM asks the service to stop.
	stopTimeout = 20 * time.Second
	// ipcStopTimeout bounds the wait for the IPC loop to close the pipe. The
	// loop is cancelled together with the engine, so it is normally done by
	// the time the engine has stopped.
	ipcStopTimeout = 5 * time.Second
)

// IsService reports whether the process was started by the service control manager.
func IsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// Run blocks until the service control manager stops the service.
func Run(build string) error {
	return svc.Run(model.ServiceName, &handler{build: build})
}

type handler struct {
	build string
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}

	dataDir := config.DataDir()
	if err := config.EnsureSecureDataDir(dataDir); err != nil {
		if !errors.Is(err, config.ErrDataDirInUse) {
			// Without a trusted data directory the service must not run.
			fmt.Fprintln(os.Stderr, err)
			return true, 1
		}
		// Another program holds the unsafe directory open. Stay up without
		// interception and retry, so SCM does not spend its restarts.
		if !waitDataDir(dataDir, req, status) {
			return false, 0
		}
	}
	logFile, err := logging.OpenRotating(filepath.Join(dataDir, "logs", "fespeed.log"))
	if err != nil {
		return true, 2
	}
	defer logFile.Close()
	log := logging.NewJSON(logFile, slog.LevelInfo)
	slog.SetDefault(log)

	breaker := newBreaker(filepath.Join(dataDir, "crashes.json"))
	force := model.PauseNone
	if breaker.Start(time.Now()) {
		force = model.PauseCrashLoop
		log.Warn("crash loop detected, interception stays off")
	}

	exe, err := os.Executable()
	if err != nil {
		log.Error("executable path", "err", err)
		return true, 3
	}
	// A previous update may have left fespeed.exe.old behind (spec 10).
	install.CleanupOld(filepath.Dir(exe))
	eng, err := engine.New(engine.Options{
		ConfigPath: config.DefaultPath(),
		ExePath:    exe,
		Build:      h.build,
		Log:        log,
		Persist:    true,
		ForcePause: force,
	})
	if err != nil {
		log.Error("engine", "err", err)
		return true, 4
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// The pipe is optional for the service's lifetime: a process squatting
	// \\.\pipe\fespeed must not keep interception off. The loop retries until
	// it gets the name; the engine starts regardless.
	pipe := &ipcLoop{
		listen: func() (ipcServer, error) {
			s, err := ipc.Listen(eng.Handle, log)
			if err != nil {
				return nil, err
			}
			return s, nil
		},
		subscribe: eng.Subscribe,
		owner: func(ctx context.Context) (uint32, error) {
			return pipeOwnerPID(ctx, ipc.PipeName)
		},
		log: log,
	}
	ipcDone := make(chan struct{})
	go func() {
		defer close(ipcDone)
		pipe.run(ctx)
	}()
	// Runs before the deferred cancel and logFile.Close: stop the loop and
	// wait until the pipe is closed.
	defer func() {
		cancel()
		select {
		case <-ipcDone:
		case <-time.After(ipcStopTimeout):
			log.Error("ipc did not stop in time")
		}
	}()

	runErr := make(chan error, 1)
	go func() { runErr <- eng.Run(ctx) }()

	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	log.Info("service started", "build", h.build)

	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case err := <-runErr:
					if err != nil {
						log.Error("engine stop", "err", err)
					}
				case <-time.After(stopTimeout):
					log.Error("engine did not stop in time")
				}
				breaker.CleanStop()
				log.Info("service stopped")
				return false, 0
			}
		case err := <-runErr:
			// The engine must only return after cancellation; anything else is a
			// failure that SCM recovery should handle.
			log.Error("engine exited", "err", err)
			return true, 10
		}
	}
}

// dataDirRetry is how often a busy data directory is checked again.
const dataDirRetry = 15 * time.Second

// waitDataDir reports the service as running (without interception) and
// retries EnsureSecureDataDir until it succeeds or SCM stops the service; it
// returns false when the service was stopped.
func waitDataDir(dir string, req <-chan svc.ChangeRequest, status chan<- svc.Status) bool {
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	t := time.NewTicker(dataDirRetry)
	defer t.Stop()
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				return false
			}
		case <-t.C:
			err := config.EnsureSecureDataDir(dir)
			if err == nil {
				return true
			}
			if !errors.Is(err, config.ErrDataDirInUse) {
				fmt.Fprintln(os.Stderr, err)
			}
		}
	}
}
