package stats

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

func TestFlowIDsAndMeta(t *testing.T) {
	r := New(newClock().Now)
	m := meta(model.ClassBulk, linkA, 1)
	m.Host = "example.com"
	m.Process = "chrome.exe"
	f1 := r.StartFlow(m)
	f2 := r.StartFlow(meta(model.ClassBulk, linkA, 2))
	if f1.ID() == 0 || f2.ID() == 0 || f1.ID() == f2.ID() {
		t.Fatalf("flow IDs %d, %d must be distinct and non-zero", f1.ID(), f2.ID())
	}
	if got := f1.Meta(); got != m {
		t.Fatalf("Meta = %+v, want %+v", got, m)
	}
	f1.SetHost("www.example.com")
	if got := f1.Meta().Host; got != "www.example.com" {
		t.Fatalf("Host = %q after SetHost", got)
	}
}

func TestSetLinkMovesAccounting(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	r.AddLink(linkB)
	f := r.StartFlow(meta(model.ClassSensitive, linkA, 1))
	f.AddRx(125000)
	f.SetLink(linkB)
	f.AddRx(250000)
	clk.Advance(time.Second)
	r.Tick()
	if l := r.Link(linkA); !near(l.Rx1, 1e6) || l.Flows != 0 {
		t.Fatalf("link A Rx1=%v Flows=%d, want 1e6/0", l.Rx1, l.Flows)
	}
	if l := r.Link(linkB); !near(l.Rx1, 2e6) || l.Flows != 1 || l.Sensitive != 1 {
		t.Fatalf("link B Rx1=%v Flows=%d Sensitive=%d, want 2e6/1/1", l.Rx1, l.Flows, l.Sensitive)
	}
	if got := f.Meta().Link; got != linkB {
		t.Fatalf("Meta().Link = %v, want %v", got, linkB)
	}
	if on := r.FlowsOn(linkB); len(on) != 1 || on[0] != f {
		t.Fatalf("FlowsOn(B) = %v, want [f]", on)
	}
	if on := r.FlowsOn(linkA); len(on) != 0 {
		t.Fatalf("FlowsOn(A) = %v, want empty", on)
	}
}

func TestFlowsSortedByRate(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	slow := r.StartFlow(meta(model.ClassBulk, linkA, 1))
	fast := r.StartFlow(meta(model.ClassSensitive, linkA, 2))
	idle := r.StartFlow(meta(model.ClassBulk, linkA, 3))
	slow.AddRx(1000)
	slow.AddTx(10)
	fast.AddRx(100000)
	clk.Advance(time.Second)
	r.Tick()

	got := r.Flows()
	if len(got) != 3 {
		t.Fatalf("Flows len = %d, want 3", len(got))
	}
	if got[0].ID != fast.ID() || got[1].ID != slow.ID() || got[2].ID != idle.ID() {
		t.Fatalf("order = %d,%d,%d, want fast,slow,idle", got[0].ID, got[1].ID, got[2].ID)
	}
	fi := got[1]
	if fi.Proto != "tcp" || fi.Src != "172.19.0.1:1" || fi.Dst != "93.184.216.34:443" ||
		fi.Class != "bulk" || fi.Link != linkA || fi.RxBytes != 1000 || fi.TxBytes != 10 {
		t.Fatalf("FlowInfo = %+v", fi)
	}
	if !near(fi.RxBps, 8000) {
		t.Fatalf("RxBps = %v, want 8000", fi.RxBps)
	}
	if want := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC).UnixMilli(); fi.StartedMs != want {
		t.Fatalf("StartedMs = %d, want %d", fi.StartedMs, want)
	}
}

func TestEndIsIdempotent(t *testing.T) {
	r := New(newClock().Now)
	r.AddLink(linkA)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 1))
	g := r.StartFlow(meta(model.ClassBulk, linkA, 2))
	f.End()
	f.End()
	if got := r.Flows(); len(got) != 1 || got[0].ID != g.ID() {
		t.Fatalf("Flows after End = %+v, want only g", got)
	}
	if on := r.FlowsOn(linkA); len(on) != 1 {
		t.Fatalf("FlowsOn after End = %d flows, want 1", len(on))
	}
}

func TestAbortCalledOnce(t *testing.T) {
	r := New(newClock().Now)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 1))
	var calls atomic.Int32
	f.SetAbort(func() { calls.Add(1) })
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.Abort()
		}()
	}
	wg.Wait()
	f.Abort()
	if got := calls.Load(); got != 1 {
		t.Fatalf("abort function called %d times, want 1", got)
	}
}

func TestAbortBeforeSetAbortIsRemembered(t *testing.T) {
	// The engine aborts every flow of a failed link; a flow that is still
	// dialing has no abort function yet and must not escape the reset.
	r := New(newClock().Now)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 1))
	f.Abort()
	var first atomic.Int32
	f.SetAbort(func() { first.Add(1) })
	if got := first.Load(); got != 1 {
		t.Fatalf("abort function set after Abort called %d times, want 1 (at once)", got)
	}
	f.Abort()
	if got := first.Load(); got != 1 {
		t.Fatalf("abort function called %d times, want 1", got)
	}
	// The flow stays aborted: a function set later runs at once too.
	var second atomic.Int32
	f.SetAbort(func() { second.Add(1) })
	if first.Load() != 1 || second.Load() != 1 {
		t.Fatalf("first=%d second=%d, want 1/1", first.Load(), second.Load())
	}
	f.SetAbort(nil) // nothing to call
}

func TestSetAbortNilClears(t *testing.T) {
	r := New(newClock().Now)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 1))
	var calls atomic.Int32
	f.SetAbort(func() { calls.Add(1) })
	f.SetAbort(nil)
	f.Abort()
	if got := calls.Load(); got != 0 {
		t.Fatalf("cleared abort function called %d times, want 0", got)
	}
}

func TestSetAbortReplacesBeforeAbort(t *testing.T) {
	r := New(newClock().Now)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 1))
	var first, second atomic.Int32
	f.SetAbort(func() { first.Add(1) })
	f.SetAbort(func() { second.Add(1) })
	f.Abort()
	if first.Load() != 0 || second.Load() != 1 {
		t.Fatalf("first=%d second=%d, want 0/1", first.Load(), second.Load())
	}
}

func TestConcurrentAddRx(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	f := r.StartFlow(meta(model.ClassBulk, linkA, 1))
	g := r.StartFlow(meta(model.ClassBulk, linkA, 2))
	const workers, perWorker = 8, 10000
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			fl := f
			if w%2 == 1 {
				fl = g
			}
			for i := 0; i < perWorker; i++ {
				fl.AddRx(10)
				fl.AddTx(1)
				if i%1000 == 0 {
					_ = r.Link(linkA)
					_ = r.Flows()
				}
			}
		}(w)
	}
	wg.Wait()
	const rxTotal, txTotal = workers * perWorker * 10, workers * perWorker
	if f.RxBytes()+g.RxBytes() != rxTotal {
		t.Fatalf("flow rx = %d, want %d", f.RxBytes()+g.RxBytes(), rxTotal)
	}
	if f.TxBytes()+g.TxBytes() != txTotal {
		t.Fatalf("flow tx = %d, want %d", f.TxBytes()+g.TxBytes(), txTotal)
	}
	// Every byte reached the link counters: the 1 s rate shows all of them.
	clk.Advance(time.Second)
	r.Tick()
	if l := r.Link(linkA); !near(l.Rx1, rxTotal*8) || !near(l.Tx1, txTotal*8) {
		t.Fatalf("link Rx1=%v Tx1=%v, want %v/%v", l.Rx1, l.Tx1, rxTotal*8, txTotal*8)
	}
}

func TestTickRacesWithTraffic(t *testing.T) {
	clk := newClock()
	r := New(clk.Now)
	r.AddLink(linkA)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				f := r.StartFlow(meta(model.ClassBulk, linkA, uint16(w*1000+i%1000)))
				f.AddRx(100)
				f.SetLink(linkB)
				f.SetHost("example.com")
				f.Abort()
				f.End()
			}
		}(w)
	}
	for i := 0; i < 50; i++ {
		clk.Advance(100 * time.Millisecond)
		r.Tick()
		_ = r.Flows()
		_, _ = r.Counts()
		if i == 25 {
			r.AddLink(linkB)
			r.RemoveLink(linkA)
		}
	}
	close(stop)
	wg.Wait()
	if n := len(r.Flows()); n != 0 {
		t.Fatalf("%d flows left after every flow ended", n)
	}
}
