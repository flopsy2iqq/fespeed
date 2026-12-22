package balancer

import (
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

const mbit = 1e6

const (
	linkA = model.LinkID("{AAAAAAAA-0000-0000-0000-000000000001}")
	linkB = model.LinkID("{BBBBBBBB-0000-0000-0000-000000000002}")
	linkC = model.LinkID("{CCCCCCCC-0000-0000-0000-000000000003}")
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// upLink is an idle Up link with a low, stable RTT and the given receive
// capacity in Mbit/s.
func upLink(id model.LinkID, capMbit float64) LinkView {
	return LinkView{
		ID:       id,
		State:    model.StateUp,
		SRTT:     30 * time.Millisecond,
		Jitter:   2 * time.Millisecond,
		MinRTT:   25 * time.Millisecond,
		CapRxBps: capMbit * mbit,
		CapTxBps: capMbit / 2 * mbit,
	}
}

func withState(v LinkView, s model.LinkState) LinkView {
	v.State = s
	return v
}

func newBalancer(t *testing.T, mode model.Mode, views ...LinkView) (*Balancer, *fakeClock) {
	t.Helper()
	clk := newClock()
	b := New(clk.Now)
	b.SetMode(mode)
	b.Update(views)
	return b, clk
}

var testDst = netip.MustParseAddrPort("203.0.113.10:443")

func bulkReq(key string) Request {
	return Request{
		Proto: model.ProtoTCP,
		Src:   netip.MustParseAddrPort("172.19.0.1:50000"),
		Dst:   testDst,
		Class: model.ClassBulk,
		Key:   key,
	}
}

func hostReq(key, host string) Request {
	r := bulkReq(key)
	r.Host = host
	return r
}

func classReq(c model.FlowClass, key string) Request {
	r := bulkReq(key)
	r.Class = c
	return r
}

func TestNewDefaults(t *testing.T) {
	b := New(nil)
	if got := b.Mode(); got != model.ModeStable {
		t.Errorf("Mode() = %q, want %q", got, model.ModeStable)
	}
	if got := b.Sensitive(); got != "" {
		t.Errorf("Sensitive() = %q, want empty", got)
	}
	// A nil clock falls back to time.Now and must not panic.
	b.Update([]LinkView{upLink(linkA, 10)})
	if d := b.Choose(bulkReq("example.com")); d.Link != linkA {
		t.Errorf("Choose with nil clock: link %q, want %q", d.Link, linkA)
	}
}

func TestSetMode(t *testing.T) {
	b := New(nil)
	b.SetMode(model.ModeMax)
	if got := b.Mode(); got != model.ModeMax {
		t.Fatalf("Mode() = %q, want max", got)
	}
	b.SetMode(model.Mode("bogus"))
	if got := b.Mode(); got != model.ModeMax {
		t.Errorf("invalid mode changed Mode() to %q", got)
	}
	b.SetMode(model.ModeStable)
	if got := b.Mode(); got != model.ModeStable {
		t.Errorf("Mode() = %q, want stable", got)
	}
}

func TestNoCandidate(t *testing.T) {
	classes := []model.FlowClass{model.ClassBulk, model.ClassSensitive, model.ClassLocal, model.ClassP2P}
	b, _ := newBalancer(t, model.ModeStable)
	for _, c := range classes {
		if d := b.Choose(classReq(c, "example.com")); d.Link != "" || len(d.Fallbacks) != 0 {
			t.Errorf("no links, class %v: got %+v, want no link", c, d)
		}
	}
	b.Update([]LinkView{withState(upLink(linkA, 100), model.StateProbing), withState(upLink(linkB, 100), model.StateDown)})
	for _, c := range classes {
		if d := b.Choose(classReq(c, "example.com")); d.Link != "" || len(d.Fallbacks) != 0 {
			t.Errorf("probing/down links, class %v: got %+v, want no link", c, d)
		}
	}
	if s := b.Sensitive(); s != "" {
		t.Errorf("Sensitive() = %q with no candidate, want empty", s)
	}
}

func TestProbingAndDownNeverChosen(t *testing.T) {
	b, _ := newBalancer(t, model.ModeMax,
		withState(upLink(linkA, 100), model.StateProbing),
		withState(upLink(linkB, 100), model.StateDown),
		upLink(linkC, 5))
	for i := 0; i < 10; i++ {
		d := b.Choose(bulkReq(fmt.Sprintf("k%d.example", i)))
		if d.Link != linkC || len(d.Fallbacks) != 0 {
			t.Fatalf("choice %d: got %+v, want only %q", i, d, linkC)
		}
		if d.Reason != "only" || d.HedgeAfter != 0 || d.Pinned {
			t.Fatalf("choice %d: got %+v, want reason only, no hedge, unpinned", i, d)
		}
	}
}

func TestLimitedOnlyWhenNoUp(t *testing.T) {
	b, _ := newBalancer(t, model.ModeMax,
		withState(upLink(linkA, 100), model.StateLimited),
		upLink(linkB, 20))
	for _, c := range []model.FlowClass{model.ClassBulk, model.ClassSensitive, model.ClassLocal} {
		d := b.Choose(classReq(c, "example.com"))
		if d.Link != linkB || slices.Contains(d.Fallbacks, linkA) {
			t.Errorf("class %v: got %+v, want %q without the Limited link", c, d, linkB)
		}
	}

	b.Update([]LinkView{
		withState(upLink(linkA, 100), model.StateLimited),
		withState(upLink(linkB, 20), model.StateDown),
	})
	for _, c := range []model.FlowClass{model.ClassBulk, model.ClassSensitive, model.ClassLocal} {
		if d := b.Choose(classReq(c, "example.com")); d.Link != linkA {
			t.Errorf("only Limited, class %v: got %+v, want %q", c, d, linkA)
		}
	}
	if s := b.Sensitive(); s != linkA {
		t.Errorf("Sensitive() = %q with only Limited A, want %q", s, linkA)
	}
}

func TestLocalGoesToPrimary(t *testing.T) {
	primary := upLink(linkB, 20)
	primary.Primary = true
	b, _ := newBalancer(t, model.ModeMax, upLink(linkA, 100), primary)

	d := b.Choose(classReq(model.ClassLocal, "192.168.1.0/24"))
	if d.Link != linkB || d.Reason != "local" || !d.Pinned || d.HedgeAfter != 0 {
		t.Fatalf("local: got %+v, want primary %q, reason local, pinned, no hedge", d, linkB)
	}
	if !slices.Equal(d.Fallbacks, []model.LinkID{linkA}) {
		t.Errorf("local fallbacks = %v, want [%s]", d.Fallbacks, linkA)
	}

	b.Update([]LinkView{upLink(linkA, 100), withState(primary, model.StateLimited)})
	d = b.Choose(classReq(model.ClassLocal, "192.168.1.0/24"))
	if d.Link != linkB || d.Reason != "local" {
		t.Errorf("local with primary limited: got %+v, want primary %q", d, linkB)
	}

	b.Update([]LinkView{upLink(linkA, 100), withState(primary, model.StateDown)})
	d = b.Choose(classReq(model.ClassLocal, "192.168.1.0/24"))
	if d.Link != linkA || d.Reason != "local" {
		t.Errorf("local with primary down: got %+v, want %q", d, linkA)
	}
}

func TestDNSClassNeverBinds(t *testing.T) {
	b, _ := newBalancer(t, model.ModeStable, upLink(linkA, 20), upLink(linkB, 100))
	d := b.Choose(classReq(model.ClassDNS, "example.com"))
	if d.Link != b.Sensitive() {
		t.Fatalf("dns: got %+v, want S %q", d, b.Sensitive())
	}
	if d := b.Choose(bulkReq("example.com")); d.Reason == "binding" {
		t.Errorf("a DNS flow created a binding: %+v", d)
	}
}

func TestConcurrentUse(t *testing.T) {
	b, clk := newBalancer(t, model.ModeStable, upLink(linkA, 100), upLink(linkB, 20))
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				key := fmt.Sprintf("k%d.example", i%37)
				dst := netip.AddrFrom4([4]byte{198, 51, byte(g), byte(i)})
				switch i % 7 {
				case 0:
					b.Update([]LinkView{upLink(linkA, 100), upLink(linkB, float64(10+i%20))})
				case 1:
					b.Confirm(key, "www."+key, linkA, dst, time.Duration(i)*time.Millisecond)
				case 2:
					b.Penalize(key, linkB)
				case 3:
					b.SetMode(model.ModeMax)
					_ = b.Mode()
				case 4:
					pin := model.LinkID("")
					if i%2 == 0 {
						pin = linkB
					}
					b.SetSensitivePin(pin)
					_ = b.Sensitive()
					clk.Advance(time.Millisecond)
				default:
					d := b.Choose(classReq(model.FlowClass(i%4), key))
					if d.Link != linkA && d.Link != linkB {
						t.Errorf("Choose returned %q", d.Link)
						return
					}
				}
			}
		}(g)
	}
	wg.Wait()
}
