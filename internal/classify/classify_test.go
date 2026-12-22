package classify

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)} }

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

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

// remote returns the i-th distinct remote address.
func remote(i int) netip.Addr { return netip.AddrFrom4([4]byte{93, 184, byte(i >> 8), byte(i)}) }

const appSrc = "172.19.0.1:50000"

func TestClassifyOrder(t *testing.T) {
	clk := newClock()
	c := New(clk.Now)
	c.SetApps(model.Apps{
		Sensitive: []string{"cs2.exe", "Discord.exe", "both.exe"},
		Bulk:      []string{"steam.exe", "BOTH.EXE"},
	})
	// Make 172.19.0.1:40000 a P2P source by fan-out.
	p2pSrc := ap("172.19.0.1:40000")
	for i := range 17 {
		c.ObserveUDP(p2pSrc, remote(i))
	}

	krpc := []byte("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe")
	utp := make([]byte, 20)
	utp[0] = 0x41

	tests := []struct {
		name string
		m    Meta
		want model.FlowClass
	}{
		{"local beats everything", Meta{Proto: model.ProtoUDP, Src: ap(appSrc), Dst: ap("192.168.1.1:53"), Exe: "steam.exe"}, model.ClassLocal},
		{"local tcp", Meta{Proto: model.ProtoTCP, Src: ap(appSrc), Dst: ap("10.1.2.3:445")}, model.ClassLocal},
		{"cgnat local", Meta{Proto: model.ProtoTCP, Src: ap(appSrc), Dst: ap("100.100.1.1:443")}, model.ClassLocal},
		{"dns udp", Meta{Proto: model.ProtoUDP, Src: ap(appSrc), Dst: ap("8.8.8.8:53"), Exe: "cs2.exe"}, model.ClassDNS},
		{"dns tcp", Meta{Proto: model.ProtoTCP, Src: ap(appSrc), Dst: ap("8.8.8.8:53")}, model.ClassDNS},
		{"bulk list beats sensitive list", Meta{Proto: model.ProtoUDP, Src: ap(appSrc), Dst: ap("1.2.3.4:27015"), Exe: "both.exe"}, model.ClassBulk},
		{"bulk list on udp game port", Meta{Proto: model.ProtoUDP, Src: ap(appSrc), Dst: ap("1.2.3.4:27015"), Exe: "steam.exe"}, model.ClassBulk},
		{"bulk list beats p2p signature", Meta{Proto: model.ProtoUDP, Src: ap(appSrc), Dst: ap("1.2.3.4:6881"), Exe: "steam.exe", FirstData: krpc}, model.ClassBulk},
		{"sensitive list on tcp 443", Meta{Proto: model.ProtoTCP, Src: ap(appSrc), Dst: ap("1.2.3.4:443"), Exe: "cs2.exe"}, model.ClassSensitive},
		{"sensitive list case-insensitive", Meta{Proto: model.ProtoTCP, Src: ap(appSrc), Dst: ap("1.2.3.4:443"), Exe: "DISCORD.EXE"}, model.ClassSensitive},
		{"sensitive list beats p2p signature", Meta{Proto: model.ProtoUDP, Src: ap(appSrc), Dst: ap("1.2.3.4:6881"), Exe: "cs2.exe", FirstData: krpc}, model.ClassSensitive},
		{"krpc", Meta{Proto: model.ProtoUDP, Src: ap(appSrc), Dst: ap("1.2.3.4:6881"), FirstData: krpc}, model.ClassP2P},
		{"utp", Meta{Proto: model.ProtoUDP, Src: ap(appSrc), Dst: ap("1.2.3.4:51413"), FirstData: utp}, model.ClassP2P},
		{"tracker", Meta{Proto: model.ProtoUDP, Src: ap(appSrc), Dst: ap("1.2.3.4:6969"), FirstData: trackerConnect(0x41727101980)}, model.ClassP2P},
		{"p2p signature on udp 443", Meta{Proto: model.ProtoUDP, Src: ap(appSrc), Dst: ap("1.2.3.4:443"), FirstData: krpc}, model.ClassP2P},
		{"p2p source by fan-out", Meta{Proto: model.ProtoUDP, Src: p2pSrc, Dst: ap("1.2.3.4:3478")}, model.ClassP2P},
		{"p2p source tcp stays bulk", Meta{Proto: model.ProtoTCP, Src: p2pSrc, Dst: ap("1.2.3.4:3478")}, model.ClassBulk},
		{"signature ignored for tcp", Meta{Proto: model.ProtoTCP, Src: ap(appSrc), Dst: ap("1.2.3.4:6881"), FirstData: krpc}, model.ClassBulk},
		{"other udp is sensitive", Meta{Proto: model.ProtoUDP, Src: ap(appSrc), Dst: ap("1.2.3.4:3478")}, model.ClassSensitive},
		{"unknown exe udp is sensitive", Meta{Proto: model.ProtoUDP, Src: ap(appSrc), Dst: ap("1.2.3.4:27015"), Exe: "game.exe"}, model.ClassSensitive},
		{"quic is bulk", Meta{Proto: model.ProtoUDP, Src: ap(appSrc), Dst: ap("1.2.3.4:443")}, model.ClassBulk},
		{"tcp 443 is bulk", Meta{Proto: model.ProtoTCP, Src: ap(appSrc), Dst: ap("1.2.3.4:443")}, model.ClassBulk},
		{"tcp other port is bulk", Meta{Proto: model.ProtoTCP, Src: ap(appSrc), Dst: ap("1.2.3.4:25565")}, model.ClassBulk},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := c.Classify(tt.m); got != tt.want {
				t.Errorf("Classify() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSetAppsReplacesLists(t *testing.T) {
	c := New(newClock().Now)
	m := Meta{Proto: model.ProtoTCP, Src: ap(appSrc), Dst: ap("1.2.3.4:443"), Exe: "cs2.exe"}
	if got := c.Classify(m); got != model.ClassBulk {
		t.Fatalf("no lists: %v", got)
	}
	c.SetApps(model.Apps{Sensitive: []string{"cs2.exe"}})
	if got := c.Classify(m); got != model.ClassSensitive {
		t.Fatalf("after SetApps: %v", got)
	}
	c.SetApps(model.Apps{})
	if got := c.Classify(m); got != model.ClassBulk {
		t.Fatalf("after clearing: %v", got)
	}
}

func TestEmptyExeNeverMatches(t *testing.T) {
	c := New(newClock().Now)
	c.SetApps(model.Apps{Sensitive: []string{""}, Bulk: []string{" "}})
	m := Meta{Proto: model.ProtoUDP, Src: ap(appSrc), Dst: ap("1.2.3.4:443")}
	if got := c.Classify(m); got != model.ClassBulk {
		t.Errorf("Classify() = %v, want bulk (unknown exe must not match an empty entry)", got)
	}
}

func TestObserveUDPThreshold(t *testing.T) {
	c := New(newClock().Now)
	src := ap(appSrc)
	for i := range 16 {
		if c.ObserveUDP(src, remote(i)) {
			t.Fatalf("became P2P at %d remotes", i+1)
		}
	}
	if c.IsP2PSource(src) {
		t.Fatal("P2P with 16 remotes")
	}
	if !c.ObserveUDP(src, remote(16)) {
		t.Fatal("17th remote did not report the transition")
	}
	if !c.IsP2PSource(src) {
		t.Fatal("not P2P after 17 remotes")
	}
	if c.ObserveUDP(src, remote(17)) {
		t.Error("transition reported twice")
	}
	if c.IsP2PSource(ap("172.19.0.1:50001")) {
		t.Error("another source is P2P")
	}
}

func TestObserveUDPSameRemoteCountsOnce(t *testing.T) {
	c := New(newClock().Now)
	src := ap(appSrc)
	for range 100 {
		if c.ObserveUDP(src, remote(1)) {
			t.Fatal("one remote made the source P2P")
		}
	}
	for i := range 15 {
		c.ObserveUDP(src, remote(100+i))
	}
	if c.IsP2PSource(src) {
		t.Fatal("16 distinct remotes made the source P2P")
	}
}

func TestObserveUDPSlidingWindow(t *testing.T) {
	clk := newClock()
	c := New(clk.Now)
	src := ap(appSrc)
	for i := range 16 {
		c.ObserveUDP(src, remote(i))
	}
	clk.Advance(61 * time.Second)
	if c.ObserveUDP(src, remote(100)) {
		t.Fatal("remotes older than 60 s were counted")
	}
	if c.IsP2PSource(src) {
		t.Fatal("P2P after the window expired")
	}

	// 10 remotes, then 7 more 30 s later: 17 within 60 s.
	src2 := ap("172.19.0.1:50002")
	for i := range 10 {
		c.ObserveUDP(src2, remote(i))
	}
	clk.Advance(30 * time.Second)
	var became bool
	for i := range 7 {
		became = c.ObserveUDP(src2, remote(10+i))
	}
	if !became || !c.IsP2PSource(src2) {
		t.Fatal("17 remotes within 60 s did not make the source P2P")
	}
}

func TestObserveUDPRefreshKeepsRemoteInWindow(t *testing.T) {
	clk := newClock()
	c := New(clk.Now)
	src := ap(appSrc)
	for i := range 16 {
		c.ObserveUDP(src, remote(i))
	}
	clk.Advance(50 * time.Second)
	for i := range 16 {
		c.ObserveUDP(src, remote(i)) // seen again: stays in the window
	}
	clk.Advance(20 * time.Second)
	if !c.ObserveUDP(src, remote(200)) {
		t.Fatal("re-observed remotes dropped out of the window")
	}
}

func TestP2PLasts10MinutesAfterLastObservation(t *testing.T) {
	clk := newClock()
	c := New(clk.Now)
	src := ap(appSrc)
	for i := range 17 {
		c.ObserveUDP(src, remote(i))
	}
	clk.Advance(5 * time.Minute)
	c.ObserveUDP(src, remote(1)) // last observation
	clk.Advance(10*time.Minute - time.Second)
	if !c.IsP2PSource(src) {
		t.Fatal("P2P ended before 10 minutes after the last observation")
	}
	clk.Advance(2 * time.Second)
	if c.IsP2PSource(src) {
		t.Fatal("still P2P more than 10 minutes after the last observation")
	}
	m := Meta{Proto: model.ProtoUDP, Src: src, Dst: ap("1.2.3.4:3478")}
	if got := c.Classify(m); got != model.ClassSensitive {
		t.Errorf("Classify after expiry = %v, want sensitive", got)
	}

	// The source can become P2P again, which is a new transition.
	var became bool
	for i := range 17 {
		became = c.ObserveUDP(src, remote(300+i)) || became
	}
	if !became {
		t.Error("second transition not reported")
	}
}

func TestStaleSourcesForgotten(t *testing.T) {
	clk := newClock()
	c := New(clk.Now)
	for p := range 1000 {
		c.ObserveUDP(netip.AddrPortFrom(netip.MustParseAddr("172.19.0.1"), uint16(10000+p)), remote(1))
	}
	clk.Advance(11 * time.Minute)
	c.ObserveUDP(ap(appSrc), remote(1)) // triggers housekeeping
	if n := c.trackedSources(); n > 1 {
		t.Errorf("%d sources still tracked after 11 idle minutes", n)
	}
}

func TestConcurrentClassify(t *testing.T) {
	c := New(time.Now)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			src := netip.AddrPortFrom(netip.MustParseAddr("172.19.0.1"), uint16(20000+g))
			for i := range 500 {
				c.ObserveUDP(src, remote(i))
				_ = c.Classify(Meta{Proto: model.ProtoUDP, Src: src, Dst: ap("1.2.3.4:3478"), Exe: "x.exe"})
				if i%100 == 0 {
					c.SetApps(model.Apps{Sensitive: []string{"x.exe"}})
				}
			}
			if !c.IsP2PSource(src) {
				t.Errorf("source %v not P2P after 500 remotes", src)
			}
		}()
	}
	wg.Wait()
}
