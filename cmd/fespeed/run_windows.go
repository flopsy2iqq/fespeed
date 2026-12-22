//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/config"
	"github.com/flopsy2iqq/fespeed/internal/engine"
	"github.com/flopsy2iqq/fespeed/internal/install"
	"github.com/flopsy2iqq/fespeed/internal/logging"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

var (
	// errServiceActive refuses "run" while the service owns the adapter.
	errServiceActive = errors.New("служба fespeed работает: остановите её (sc stop fespeed) или используйте её")
	// errRunActive refuses "run", "start" and "install" while a run console
	// owns the adapter.
	errRunActive = errors.New("работает fespeed run: завершите его (Ctrl+C) и повторите")
)

// lockRun takes the run lock for this console and checks that the service
// is not active. Both engines use the same adapter, and the cleanup at
// engine start would delete the capture routes of the other one. The lock is
// held until release or the end of the process.
func lockRun() (*heldLock, error) {
	l, err := acquireLock(runLockName)
	if errors.Is(err, errLockHeld) {
		return nil, errRunActive
	}
	if err != nil {
		return nil, err
	}
	// The service does not take the run lock; its state shows whether it
	// runs. Without an answer from the service manager the lock decides.
	if st, _, err := queryService(); err == nil && serviceActive(st) {
		l.release()
		return nil, errServiceActive
	}
	return l, nil
}

// serviceActive reports whether a service process exists that may own the
// adapter or still be releasing it.
func serviceActive(st install.State) bool {
	return st == install.StartPending || st == install.Running || st == install.StopPending
}

// refuseWhileRunActive keeps "start" and "install" from starting the service
// next to a run console.
func refuseWhileRunActive() error {
	held, err := lockHeld(runLockName)
	if err != nil {
		return err
	}
	if held {
		return errRunActive
	}
	return nil
}

// runConsole runs the engine in the foreground for development and live tests.
func runConsole(args []string) error {
	ensureConsole()
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var sources multiFlag
	fs.Var(&sources, "source", "source adapter alias or GUID (repeatable)")
	primary := fs.String("primary", "", "primary source alias or GUID")
	dur := fs.Duration("for", 0, "stop after this duration")
	logPath := fs.String("log", "", "also write the log to this file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !isElevated() {
		return errors.New("для run нужны права администратора: запустите консоль от имени администратора")
	}
	// Before anything touches Wintun, the adapter or the routes.
	lock, err := lockRun()
	if err != nil {
		return err
	}
	defer lock.release()

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := install.SetupWintun(filepath.Dir(exe)); err != nil {
		return fmt.Errorf("wintun.dll: %w", err)
	}

	var out io.Writer = os.Stdout
	if *logPath != "" {
		f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		out = io.MultiWriter(os.Stdout, f)
	}
	log := logging.NewText(out, slog.LevelDebug)
	slog.SetDefault(log)

	eng, err := engine.New(engine.Options{
		ConfigPath: config.DefaultPath(),
		ExePath:    exe,
		Build:      build,
		Log:        log,
		Persist:    false,
		Override:   sources,
		Primary:    *primary,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if *dur > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *dur)
		defer cancel()
	}

	done := make(chan error, 1)
	go func() { done <- eng.Run(ctx) }()

	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case err := <-done:
			fmt.Fprintln(out, "fespeed остановлен")
			return err
		case <-tick.C:
			fmt.Fprintln(out, snapshotLine(eng.Snapshot()))
		}
	}
}

func snapshotLine(s model.Snapshot) string {
	var b strings.Builder
	state := "активен"
	if !s.Power.Active {
		state = "пауза: " + string(s.Power.Reason)
		if s.Power.Detail != "" {
			state += " (" + s.Power.Detail + ")"
		}
	}
	fmt.Fprintf(&b, "[%s] %s, режим %s, приём %.1f Мбит/с, отдача %.1f Мбит/с, потоков %d+%d",
		s.Time.Format("15:04:05"), state, s.Mode, s.TotalRxBps/1e6, s.TotalTxBps/1e6, s.FlowsSensitive, s.FlowsBulk)
	for _, l := range s.Links {
		mark := ""
		if l.ID == s.SensitiveLink {
			mark = " S"
		}
		fmt.Fprintf(&b, "\n    %s%s: %s, %s, приём %.1f, отдача %.1f Мбит/с, пинг %.0f мс, потери %.1f%%, потоков %d",
			l.Alias, mark, l.StateName, l.IPv4, l.RxBps/1e6, l.TxBps/1e6, l.SRTTMs, l.LossPct, l.Flows)
	}
	for _, w := range s.Warnings {
		fmt.Fprintf(&b, "\n    ! %s", w.Text)
	}
	return b.String()
}
