package svc

import (
	"context"
	"log/slog"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/engine"
)

const (
	// ipcRetryMin and ipcRetryMax bound the exponential backoff between
	// attempts to create the pipe.
	ipcRetryMin = time.Second
	ipcRetryMax = 30 * time.Second
	// ipcOwnerProbeTimeout bounds the lookup of the process that holds the
	// pipe name after the first failed attempt.
	ipcOwnerProbeTimeout = 2 * time.Second
)

// Log messages of the IPC loop; tests match on them.
const (
	msgListenFailed    = "ipc listen failed, retrying"
	msgListenRecovered = "ipc listening"
	msgServeFailed     = "ipc serve"
	msgServeStopped    = "ipc server stopped, listening again"
)

// ipcServer is the part of *ipc.Server the loop uses.
type ipcServer interface {
	Serve(ctx context.Context) error
	Broadcast(event string, data any)
	Close() error
}

// ipcLoop keeps the IPC pipe served for the lifetime of the service. The pipe
// is optional: the engine runs whether or not it exists. Any local process
// can create \\.\pipe\fespeed while the service is not holding it (during an
// update, a restart or after a crash); the first-instance create then fails.
// Instead of exiting, which SCM retries only twice, the loop retries with
// capped exponential backoff and takes the pipe once the name is free. The
// GUI rejects a foreign pipe server by its PID, so it only waits meanwhile.
type ipcLoop struct {
	// listen creates the pipe (ipc.Listen in the service).
	listen func() (ipcServer, error)
	// subscribe returns engine events for the server to broadcast
	// (engine.Subscribe in the service).
	subscribe func() (<-chan engine.Event, func())
	// owner, when not nil, returns the process id of the pipe server holding
	// the name; it is asked once per run of failures, for the log.
	owner func(ctx context.Context) (uint32, error)
	log   *slog.Logger
	// wait sleeps d and reports false when ctx ended first. Nil means
	// sleepCtx; tests replace it.
	wait func(ctx context.Context, d time.Duration) bool
}

// run serves the pipe until ctx ends and returns once the server is closed.
func (l *ipcLoop) run(ctx context.Context) {
	wait := l.wait
	if wait == nil {
		wait = sleepCtx
	}
	delay := ipcRetryMin
	failures := 0
	for ctx.Err() == nil {
		srv, err := l.listen()
		if err != nil {
			failures++
			l.logListenFailure(ctx, failures, err, delay)
		} else {
			if failures > 0 {
				l.log.Info(msgListenRecovered, "failed_attempts", failures)
			}
			failures, delay = 0, ipcRetryMin
			l.serve(ctx, srv)
			if ctx.Err() != nil {
				return
			}
		}
		if !wait(ctx, delay) {
			return
		}
		delay = nextIPCRetry(delay)
	}
}

// logListenFailure logs the first failure of a run at Error, with the owner
// of the name when it can be found, and the repeats at Debug so that a long
// squat does not flood the log.
func (l *ipcLoop) logListenFailure(ctx context.Context, failures int, err error, delay time.Duration) {
	if failures > 1 {
		l.log.Debug(msgListenFailed, "err", err, "attempt", failures, "retry_in", delay)
		return
	}
	attrs := []any{"err", err, "retry_in", delay}
	if l.owner != nil {
		pctx, cancel := context.WithTimeout(ctx, ipcOwnerProbeTimeout)
		pid, perr := l.owner(pctx)
		cancel()
		if perr != nil {
			attrs = append(attrs, "pipe_owner_err", perr)
		} else {
			attrs = append(attrs, "pipe_owner_pid", pid)
		}
	}
	l.log.Error(msgListenFailed, attrs...)
}

// serve runs srv with an event pump until Serve returns, then closes srv and
// stops the pump.
func (l *ipcLoop) serve(ctx context.Context, srv ipcServer) {
	events, unsubscribe := l.subscribe()
	pumped := make(chan struct{})
	go func() {
		defer close(pumped)
		for ev := range events {
			srv.Broadcast(ev.Name, ev.Data)
		}
	}()
	err := srv.Serve(ctx)
	_ = srv.Close() // Serve closes the server on return; Close is idempotent
	unsubscribe()
	<-pumped
	switch {
	case ctx.Err() != nil:
	case err != nil:
		l.log.Error(msgServeFailed, "err", err)
	default:
		l.log.Warn(msgServeStopped)
	}
}

// nextIPCRetry doubles d up to ipcRetryMax.
func nextIPCRetry(d time.Duration) time.Duration {
	return min(2*d, ipcRetryMax)
}

// sleepCtx sleeps d and reports false when ctx ends first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
