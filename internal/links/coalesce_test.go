package links

import (
	"sync"
	"testing"
	"time"
)

// count drains c for d and returns how many signals arrived.
func count(c <-chan struct{}, d time.Duration) int {
	n := 0
	deadline := time.After(d)
	for {
		select {
		case <-c:
			n++
		case <-deadline:
			return n
		}
	}
}

func TestCoalescerSingleKick(t *testing.T) {
	c := newCoalescer(30*time.Millisecond, 200*time.Millisecond)
	defer c.stop()
	start := time.Now()
	c.kick()
	select {
	case <-c.out:
		if el := time.Since(start); el < 25*time.Millisecond {
			t.Fatalf("signal after %v, want >= delay", el)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no signal")
	}
	if n := count(c.out, 100*time.Millisecond); n != 0 {
		t.Fatalf("got %d extra signals", n)
	}
}

func TestCoalescerBurstGivesOneSignal(t *testing.T) {
	c := newCoalescer(40*time.Millisecond, time.Second)
	defer c.stop()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				c.kick()
			}
		}()
	}
	wg.Wait()
	if n := count(c.out, 300*time.Millisecond); n != 1 {
		t.Fatalf("got %d signals, want 1", n)
	}
}

func TestCoalescerMaxWaitPreventsStarvation(t *testing.T) {
	c := newCoalescer(50*time.Millisecond, 150*time.Millisecond)
	defer c.stop()
	stop := time.After(700 * time.Millisecond)
	got := 0
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
loop:
	for {
		select {
		case <-tick.C:
			c.kick()
		case <-c.out:
			got++
		case <-stop:
			break loop
		}
	}
	if got < 2 {
		t.Fatalf("got %d signals during a continuous event stream, want >= 2", got)
	}
}

func TestCoalescerChannelHoldsOneSignal(t *testing.T) {
	c := newCoalescer(10*time.Millisecond, 50*time.Millisecond)
	defer c.stop()
	if cap(c.out) != 1 {
		t.Fatalf("cap = %d, want 1", cap(c.out))
	}
	for i := 0; i < 3; i++ {
		c.kick()
		time.Sleep(40 * time.Millisecond) // nobody reads: the send must not block
	}
	if n := count(c.out, 50*time.Millisecond); n != 1 {
		t.Fatalf("got %d buffered signals, want 1", n)
	}
}

func TestCoalescerStopCancelsPending(t *testing.T) {
	c := newCoalescer(30*time.Millisecond, 100*time.Millisecond)
	c.kick()
	c.stop()
	c.kick() // after stop: ignored
	if n := count(c.out, 120*time.Millisecond); n != 0 {
		t.Fatalf("got %d signals after stop", n)
	}
	c.stop() // idempotent
}
