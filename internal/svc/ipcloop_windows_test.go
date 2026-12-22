//go:build windows

package svc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

// testPipeName returns a pipe name no other test or process uses.
func testPipeName(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return `\\.\pipe\fespeed-svc-test-` + hex.EncodeToString(b)
}

// squat holds name the way a hostile local process would: it creates the
// first instance and keeps accepting (and dropping) clients so the name stays
// taken until release is called.
func squat(t *testing.T, name string) (release func()) {
	t.Helper()
	ln, err := winio.ListenPipe(name, nil)
	if err != nil {
		t.Fatalf("squat %s: %v", name, err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	var released bool
	release = func() {
		if released {
			return
		}
		released = true
		_ = ln.Close()
		<-done
	}
	t.Cleanup(release)
	return release
}

func TestPipeOwnerPIDReportsServerProcess(t *testing.T) {
	name := testPipeName(t)
	squat(t, name)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pid, err := pipeOwnerPID(ctx, name)
	if err != nil {
		t.Fatalf("pipeOwnerPID: %v", err)
	}
	if want := uint32(os.Getpid()); pid != want {
		t.Fatalf("pid = %d, want %d", pid, want)
	}
}

func TestPipeOwnerPIDFailsWithoutPipe(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if pid, err := pipeOwnerPID(ctx, testPipeName(t)); err == nil {
		t.Fatalf("pipeOwnerPID of a missing pipe = %d, want error", pid)
	}
}

// listenerServer serves a bare pipe listener for the squat test.
type listenerServer struct{ ln net.Listener }

func (s listenerServer) Serve(ctx context.Context) error {
	<-ctx.Done()
	return s.ln.Close()
}
func (s listenerServer) Broadcast(string, any) {}
func (s listenerServer) Close() error          { return s.ln.Close() }

// The failure scenario end to end with real pipes: the name is taken when the
// service starts, the first-instance create fails, the loop names the owner,
// and it takes the pipe over once the squatter exits.
func TestIPCLoopTakesPipeAfterSquatterExits(t *testing.T) {
	name := testPipeName(t)
	release := squat(t, name)

	listened := make(chan struct{})
	var listenedOnce sync.Once
	attempts := make(chan struct{}, 64)
	logs := &recHandler{}
	l := &ipcLoop{
		listen: func() (ipcServer, error) {
			select {
			case attempts <- struct{}{}:
			default:
			}
			ln, err := winio.ListenPipe(name, nil) // first instance, like ipc.Listen
			if err != nil {
				return nil, err
			}
			listenedOnce.Do(func() { close(listened) })
			return listenerServer{ln}, nil
		},
		subscribe: (&fakeEvents{}).subscribe,
		owner: func(ctx context.Context) (uint32, error) {
			return pipeOwnerPID(ctx, name)
		},
		log: slog.New(logs),
		wait: func(ctx context.Context, _ time.Duration) bool {
			return sleepCtx(ctx, 10*time.Millisecond)
		},
	}
	startLoop(t, l)

	for range 3 {
		select {
		case <-attempts:
		case <-time.After(5 * time.Second):
			t.Fatal("listen was not retried")
		}
	}
	select {
	case <-listened:
		t.Fatal("listen succeeded while the name was squatted")
	default:
	}
	recs := logs.withMessage(msgListenFailed)
	if len(recs) == 0 || recs[0].Level != slog.LevelError {
		t.Fatalf("first listen failure not logged at ERROR: %v", recs)
	}
	if v, ok := recordAttr(recs[0], "pipe_owner_pid"); !ok || v.Uint64() != uint64(os.Getpid()) {
		t.Fatalf("pipe_owner_pid = %v (present %v), want %d", v, ok, os.Getpid())
	}

	release()
	waitClosed(t, listened, "listen after the squatter released the name")
}
