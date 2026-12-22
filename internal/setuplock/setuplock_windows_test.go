package setuplock

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// helperEnv makes the test binary act as another fespeed process: it takes
// the lock named by the variable and holds it until its input ends.
const helperEnv = "FESPEED_SETUPLOCK_HELPER"

// openSDDL lets the tests share a lock without administrator rights.
const openSDDL = "D:(A;;GA;;;WD)"

var seq atomic.Int32

// privateLock gives the test a lock of its own and a short wait.
func privateLock(t *testing.T, w time.Duration) string {
	t.Helper()
	oldName, oldSDDL, oldWait := lockName, lockSDDL, wait
	lockSDDL = openSDDL
	lockName = fmt.Sprintf(`Local\fespeed-setup-test-%d-%d`, os.Getpid(), seq.Add(1))
	wait = w
	t.Cleanup(func() { lockName, lockSDDL, wait = oldName, oldSDDL, oldWait })
	return lockName
}

func TestDoReturnsTheErrorOfTheCall(t *testing.T) {
	privateLock(t, time.Second)
	boom := errors.New("boom")
	if err := Do(func() error { return boom }); err != boom {
		t.Fatalf("Do = %v, want %v", err, boom)
	}
	if err := Do(func() error { return nil }); err != nil {
		t.Fatalf("Do after a failed call = %v: the lock was not released", err)
	}
}

func TestDoRunsOneCallAtATime(t *testing.T) {
	privateLock(t, 10*time.Second)
	var running, most atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := Do(func() error {
				n := running.Add(1)
				for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
				}
				time.Sleep(10 * time.Millisecond)
				running.Add(-1)
				return nil
			})
			if err != nil {
				t.Errorf("Do: %v", err)
			}
		}()
	}
	wg.Wait()
	if most.Load() != 1 {
		t.Fatalf("%d calls ran at the same time", most.Load())
	}
}

// TestLockHelperProcess is not a test: it is the other process of the tests
// below.
func TestLockHelperProcess(t *testing.T) {
	name := os.Getenv(helperEnv)
	if name == "" {
		return
	}
	lockName, lockSDDL = name, openSDDL
	err := Do(func() error {
		fmt.Println("HELD")
		io.Copy(io.Discard, os.Stdin)
		return nil
	})
	if err != nil {
		fmt.Println("ERR", err)
		os.Exit(3)
	}
	os.Exit(0)
}

// holdElsewhere starts a process that holds the lock.
func holdElsewhere(t *testing.T, name string) (finish func(), kill func()) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestLockHelperProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(), helperEnv+"="+name)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	end := func(f func()) func() { return func() { once.Do(func() { f(); cmd.Wait() }) } }
	finish = end(func() { stdin.Close() })
	kill = end(func() { cmd.Process.Kill() })
	t.Cleanup(kill)
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || line[:4] != "HELD" {
		t.Fatalf("helper said %q (%v)", line, err)
	}
	return finish, kill
}

func TestDoGivesUpOnABusyLock(t *testing.T) {
	name := privateLock(t, 100*time.Millisecond)
	finish, _ := holdElsewhere(t, name)
	ran := false
	err := Do(func() error { ran = true; return nil })
	if !errors.Is(err, ErrBusy) || ran {
		t.Fatalf("Do = %v, ran = %v; want ErrBusy without a call", err, ran)
	}
	finish()
	if err := Do(func() error { ran = true; return nil }); err != nil || !ran {
		t.Fatalf("after the other process finished: Do = %v, ran = %v", err, ran)
	}
}

func TestDoSurvivesAKilledHolder(t *testing.T) {
	name := privateLock(t, 5*time.Second)
	_, kill := holdElsewhere(t, name)
	kill()
	if err := Do(func() error { return nil }); err != nil {
		t.Fatalf("Do after the holder was killed = %v", err)
	}
}

func TestDoTakesOverAnAbandonedLock(t *testing.T) {
	// A thread that ends while it owns a mutex abandons it. The setup it was
	// doing is repeatable, so the next owner simply goes on.
	privateLock(t, time.Second)
	keep, err := openMutex(lockName)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(keep)
	done := make(chan error)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread dies with the goroutine
		done <- lockMutex(keep, time.Second)
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := Do(func() error { return nil }); err != nil {
		t.Fatalf("Do = %v", err)
	}
}
