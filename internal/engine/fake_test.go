package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/config"
	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/netstack"
	"github.com/flopsy2iqq/fespeed/internal/probe"
	"github.com/flopsy2iqq/fespeed/internal/relay"
	"github.com/flopsy2iqq/fespeed/internal/sysconf"
)

const (
	guidEth   = model.LinkID("{11111111-1111-1111-1111-111111111111}")
	guidPhone = model.LinkID("{22222222-2222-2222-2222-222222222222}")
	guidWifi  = model.LinkID("{33333333-3333-3333-3333-333333333333}")
	guidVPN   = model.LinkID("{44444444-4444-4444-4444-444444444444}")
	guidTun   = model.LinkID("{6B1D3F2A-4C5E-4F6A-9B7C-1D2E3F405162}")
	guidNew   = model.LinkID("{55555555-5555-5555-5555-555555555555}")
)

func ethInfo() model.LinkInfo {
	return model.LinkInfo{
		ID: guidEth, Alias: "Ethernet 2", Description: "Realtek PCIe GbE", LUID: 0x1000, IfIndex: 7, IfType: 6,
		Kind: model.KindEthernet, OperUp: true, IPv4: netip.MustParseAddr("192.168.1.10"), PrefixLen: 24,
		Gateway: netip.MustParseAddr("192.168.1.1"), DNS: []netip.Addr{netip.MustParseAddr("192.168.1.1")},
		DNSSuffix: "lan", HasDefaultRoute: true, Metric: 25,
		Fingerprint: model.Fingerprint{ComponentID: "pci\\ven_10ec", Description: "Realtek PCIe GbE"},
	}
}

func phoneInfo() model.LinkInfo {
	return model.LinkInfo{
		ID: guidPhone, Alias: "Ethernet 5", Description: "Remote NDIS based Internet Sharing Device", LUID: 0x2000,
		IfIndex: 12, IfType: 6, Kind: model.KindMobile, OperUp: true, IPv4: netip.MustParseAddr("192.168.42.100"),
		PrefixLen: 24, Gateway: netip.MustParseAddr("192.168.42.129"), DNS: []netip.Addr{netip.MustParseAddr("192.168.42.129")},
		HasDefaultRoute: true, HasGlobalIPv6: true, Metric: 25,
		Fingerprint: model.Fingerprint{ComponentID: "usb\\class_e0", USBVidPid: "VID_18D1&PID_4EE7", Description: "Remote NDIS based Internet Sharing Device"},
	}
}

func wifiInfo() model.LinkInfo {
	return model.LinkInfo{
		ID: guidWifi, Alias: "Wi-Fi 2", Description: "TP-Link Wireless USB Adapter", LUID: 0x3000, IfIndex: 15,
		IfType: 71, Kind: model.KindWiFi, OperUp: false,
		Fingerprint: model.Fingerprint{ComponentID: "usb\\vid_2357", Description: "TP-Link Wireless USB Adapter"},
	}
}

func vpnInfo() model.LinkInfo {
	return model.LinkInfo{
		ID: guidVPN, Alias: "Radmin VPN", Description: "Famatech Radmin VPN Ethernet Adapter", LUID: 0x4000,
		IfIndex: 20, IfType: 6, Kind: model.KindEthernet, OperUp: true, IPv4: netip.MustParseAddr("26.1.2.3"),
		PrefixLen: 8, HasDefaultRoute: true, Hidden: true, Metric: 9256,
	}
}

func tunInfo() model.LinkInfo {
	return model.LinkInfo{
		ID: guidTun, Alias: "fespeed", Description: "fespeed Tunnel", LUID: 0x9000, IfIndex: 30, IfType: 53,
		Kind: model.KindOther, OperUp: true, IPv4: netip.MustParseAddr("172.19.0.1"), PrefixLen: 30, Hidden: true,
	}
}

// fakeClock is a manual clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: t0} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// fakeOS records every OS-facing call of the engine.
type fakeOS struct {
	mu       sync.Mutex
	infos    []model.LinkInfo
	calls    []string
	flags    map[uint64]sysconf.IfFlags
	vpnAlias string
	speedify bool
	minimize bool
	equal    bool
	internet map[model.LinkID]bool
	checks   int
	burst    map[model.LinkID][]model.RoundOutcome
	probers  []*fakeProber
	fail     map[string]error // call name -> error to return
	relays   []*fakeRelay
	devs     []*fakeDev
	fws      []*fakeFW
	nets     map[model.LinkID][]model.WifiNetwork
	connects []string
	dials    []string
	exits    []int
	wdQuery  func(ctx context.Context, server netip.AddrPort) error
	watcher  *fakeWatcher
	// onList runs inside every listLinks call, outside f.mu.
	onList func()
	// stackLinger delays the return of stack.Run after the device closed,
	// like a stack whose loops are slow to stop.
	stackLinger time.Duration
	// routes, when set, make otherVPN run sysconf.PathOwner over them like
	// the real check; vpnAlias is then ignored. managed records the managed
	// LUIDs of every otherVPN call.
	routes  []sysconf.Route
	managed [][]uint64
	// hardware answers hardwareInterface; hwErr fails it for a LUID.
	hardware map[uint64]bool
	hwErr    map[uint64]error
	// pipeDials makes dialTCP and dialUDP succeed with one end of a net.Pipe
	// (conns keeps the returned ends); onDial runs inside every dial.
	pipeDials bool
	conns     []net.Conn
	onDial    func(network string, l dialer.Link)
	// hooks run inside the recorded call of that name, outside f.mu, before
	// it returns: a hook that sleeps or blocks makes the call slow or stuck.
	hooks map[string]func()
	// quietTun: a device delivers no packets until its capture routes are
	// added, like a real adapter that nothing routes into yet.
	quietTun bool
	// measure answers measureDownload; nil blocks until the measurement is
	// cancelled, so tests that do not care never see a result. measures
	// records every call.
	measure  func(ctx context.Context, l dialer.Link) (float64, error)
	measures []measureCall
}

type measureCall struct {
	link     dialer.Link
	maxBytes int64
	maxTime  time.Duration
}

func (f *fakeOS) setMeasure(fn func(ctx context.Context, l dialer.Link) (float64, error)) {
	f.mu.Lock()
	f.measure = fn
	f.mu.Unlock()
}

func (f *fakeOS) measureCalls() []measureCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.measures)
}

func newFakeOS(infos ...model.LinkInfo) *fakeOS {
	return &fakeOS{
		infos:    infos,
		flags:    make(map[uint64]sysconf.IfFlags),
		internet: make(map[model.LinkID]bool),
		burst:    make(map[model.LinkID][]model.RoundOutcome),
		fail:     make(map[string]error),
		nets:     make(map[model.LinkID][]model.WifiNetwork),
		hardware: make(map[uint64]bool),
		hwErr:    make(map[uint64]error),
		hooks:    make(map[string]func()),
		watcher:  &fakeWatcher{ch: make(chan struct{}, 1)},
	}
}

func (f *fakeOS) setHook(name string, hook func()) {
	f.mu.Lock()
	f.hooks[name] = hook
	f.mu.Unlock()
}

// release returns a function that unblocks the stuck calls waiting on the
// returned channel; it is safe to call more than once and runs at cleanup.
func release(t *testing.T) (<-chan struct{}, func()) {
	ch := make(chan struct{})
	var once sync.Once
	free := func() { once.Do(func() { close(ch) }) }
	t.Cleanup(free)
	return ch, free
}

func (f *fakeOS) exitCodes() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.exits)
}

func (f *fakeOS) lastManaged() []uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.managed) == 0 {
		return nil
	}
	return f.managed[len(f.managed)-1]
}

// dial is the fake of dialTCP and dialUDP.
func (f *fakeOS) dial(network string, l dialer.Link, dst netip.AddrPort) (net.Conn, error) {
	f.mu.Lock()
	f.dials = append(f.dials, network+" "+string(l.ID)+" "+dst.String())
	hook, pipe := f.onDial, f.pipeDials
	f.mu.Unlock()
	if hook != nil {
		hook(network, l)
	}
	if !pipe {
		return nil, errors.New("fake dial")
	}
	c, peer := net.Pipe()
	f.mu.Lock()
	f.conns = append(f.conns, peer)
	f.mu.Unlock()
	return c, nil
}

func (f *fakeOS) record(name string) error {
	f.mu.Lock()
	f.calls = append(f.calls, name)
	err, hook := f.fail[name], f.hooks[name]
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	return err
}

func (f *fakeOS) setInfos(infos ...model.LinkInfo) {
	f.mu.Lock()
	f.infos = infos
	f.mu.Unlock()
}

func (f *fakeOS) setFail(name string, err error) {
	f.mu.Lock()
	f.fail[name] = err
	f.mu.Unlock()
}

func (f *fakeOS) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeOS) count(name string) int {
	n := 0
	for _, c := range f.callList() {
		if c == name {
			n++
		}
	}
	return n
}

func (f *fakeOS) resetCalls() {
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
}

func (f *fakeOS) lastRelay() *fakeRelay {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.relays) == 0 {
		return nil
	}
	return f.relays[len(f.relays)-1]
}

func (f *fakeOS) probersFor(id model.LinkID) []*fakeProber {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*fakeProber
	for _, p := range f.probers {
		if p.link.ID == id {
			out = append(out, p)
		}
	}
	return out
}

func (f *fakeOS) system() system {
	s := portableSystem()
	s.listLinks = func() ([]model.LinkInfo, error) {
		if err := f.record("listLinks"); err != nil {
			return nil, err
		}
		f.mu.Lock()
		hook := f.onList
		f.mu.Unlock()
		if hook != nil {
			hook()
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		return slices.Clone(f.infos), nil
	}
	s.watchLinks = func() (linkWatcher, error) {
		if err := f.record("watchLinks"); err != nil {
			return nil, err
		}
		return f.watcher, nil
	}
	s.newProber = func(l dialer.Link, onRound func(probe.Round), onHTTPS func(probe.HTTPSResult), _ *slog.Logger) prober {
		f.mu.Lock()
		defer f.mu.Unlock()
		p := &fakeProber{os: f, link: l, onRound: onRound, onHTTPS: onHTTPS, running: make(chan struct{})}
		f.probers = append(f.probers, p)
		return p
	}
	s.checkInternet = func(_ context.Context, l dialer.Link) bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.checks++
		return f.internet[l.ID]
	}
	s.measureDownload = func(ctx context.Context, l dialer.Link, maxBytes int64, maxTime time.Duration) (float64, error) {
		f.mu.Lock()
		f.measures = append(f.measures, measureCall{link: l, maxBytes: maxBytes, maxTime: maxTime})
		fn := f.measure
		f.mu.Unlock()
		if fn == nil {
			<-ctx.Done()
			return 0, ctx.Err()
		}
		return fn(ctx, l)
	}
	s.interfaceFlags = func(luid uint64) (sysconf.IfFlags, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.flags[luid], nil
	}
	s.otherVPN = func(managed []uint64, own uint64) (string, bool, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.managed = append(f.managed, slices.Clone(managed))
		if f.routes == nil {
			return f.vpnAlias, f.vpnAlias != "", nil
		}
		luid, foreign := sysconf.PathOwner(f.routes, managed, own, sysconf.OtherVPNTargets)
		if !foreign {
			return "", false, nil
		}
		for _, info := range f.infos {
			if info.LUID == luid {
				return info.Alias, true, nil
			}
		}
		return fmt.Sprintf("%#x", luid), true, nil
	}
	s.hardwareInterface = func(luid uint64) (bool, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if err := f.hwErr[luid]; err != nil {
			return false, err
		}
		return f.hardware[luid], nil
	}
	s.speedifyConnected = func() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.speedify }
	s.minimizeConnections = func() (bool, error) { f.mu.Lock(); defer f.mu.Unlock(); return f.minimize, nil }
	s.equalMetrics = func([]uint64) bool { f.mu.Lock(); defer f.mu.Unlock(); return f.equal }
	s.flushDNS = func() error { return f.record("flushDNS") }
	s.tunCleanup = func() error { return f.record("tunCleanup") }
	s.chooseSubnet = func() (netip.Prefix, error) {
		if err := f.record("chooseSubnet"); err != nil {
			return netip.Prefix{}, err
		}
		return netip.MustParsePrefix("172.19.0.0/30"), nil
	}
	s.openTun = func(prefix netip.Prefix) (tunDevice, error) {
		if err := f.record("openTun"); err != nil {
			return nil, err
		}
		f.mu.Lock()
		d := &fakeDev{os: f, closed: make(chan struct{}), routed: make(chan struct{})}
		if !f.quietTun {
			d.routeOnce.Do(func() { close(d.routed) })
		}
		f.devs = append(f.devs, d)
		f.mu.Unlock()
		return d, nil
	}
	s.setMulticastRoutes = func(luid uint64) error { return f.record(fmt.Sprintf("setMulticast:%#x", luid)) }
	s.clearMulticastRoutes = func() error { return f.record("clearMulticast") }
	s.openFirewall = func(appPath string, tunLUID uint64, _ *slog.Logger) (firewall, error) {
		if err := f.record("openFirewall"); err != nil {
			return nil, err
		}
		fw := &fakeFW{os: f}
		f.mu.Lock()
		f.fws = append(f.fws, fw)
		f.mu.Unlock()
		return fw, nil
	}
	s.newStack = func(dev netstack.Device, h netstack.Handlers, o netstack.Options) (netStack, error) {
		if err := f.record("newStack"); err != nil {
			return nil, err
		}
		return &fakeStack{os: f, dev: dev, h: h, o: o, closed: make(chan struct{}), fail: make(chan error, 1)}, nil
	}
	s.newRelay = func(d relay.Deps) flowRelay {
		f.record("newRelay")
		r := &fakeRelay{os: f, deps: d}
		f.mu.Lock()
		f.relays = append(f.relays, r)
		f.mu.Unlock()
		return r
	}
	s.newICMP = func(func([]byte) error, func(netip.Addr) (netip.Addr, bool), *slog.Logger) icmpProxy {
		f.record("newICMP")
		return &fakeICMP{os: f}
	}
	s.processes = func() ([]model.ProcessInfo, error) {
		return []model.ProcessInfo{{PID: 4, Exe: "steam.exe"}}, nil
	}
	s.wifiNetworks = func(id model.LinkID) ([]model.WifiNetwork, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.nets[id], nil
	}
	s.wifiConnect = func(id model.LinkID, profile string) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.connects = append(f.connects, string(id)+"/"+profile)
		return nil
	}
	s.dialTCP = func(_ context.Context, l dialer.Link, dst netip.AddrPort) (net.Conn, error) {
		return f.dial("tcp", l, dst)
	}
	s.dialUDP = func(_ context.Context, l dialer.Link, dst netip.AddrPort) (net.Conn, error) {
		return f.dial("udp", l, dst)
	}
	s.watchdogQuery = func(ctx context.Context, server netip.AddrPort) error {
		f.mu.Lock()
		q := f.wdQuery
		f.mu.Unlock()
		if q != nil {
			return q(ctx, server)
		}
		return nil
	}
	s.exit = func(code int) {
		f.mu.Lock()
		f.exits = append(f.exits, code)
		f.mu.Unlock()
	}
	return s
}

type fakeWatcher struct {
	ch     chan struct{}
	mu     sync.Mutex
	closed int
}

func (w *fakeWatcher) Changes() <-chan struct{} { return w.ch }
func (w *fakeWatcher) Close() error {
	w.mu.Lock()
	w.closed++
	w.mu.Unlock()
	return nil
}

type fakeProber struct {
	os      *fakeOS
	link    dialer.Link
	onRound func(probe.Round)
	onHTTPS func(probe.HTTPSResult)
	running chan struct{}
	mu      sync.Mutex
	runs    int
	stopped bool
}

func (p *fakeProber) Run(ctx context.Context) {
	p.mu.Lock()
	p.runs++
	p.mu.Unlock()
	<-ctx.Done()
	p.mu.Lock()
	p.stopped = true
	p.mu.Unlock()
}

func (p *fakeProber) Burst(ctx context.Context, n int, gap time.Duration) []model.RoundOutcome {
	p.os.mu.Lock()
	outs := p.os.burst[p.link.ID]
	p.os.mu.Unlock()
	if outs == nil {
		outs = []model.RoundOutcome{model.RoundBoth, model.RoundBoth, model.RoundBoth}
	}
	return slices.Clone(outs)
}

func (p *fakeProber) isStopped() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stopped
}

type fakeDev struct {
	os        *fakeOS
	closeOnce sync.Once
	closed    chan struct{}
	routeOnce sync.Once
	routed    chan struct{} // closed once traffic reaches the device
}

// ReadPacket delivers a one-byte packet every 10 ms until the device closes,
// so the TUN heartbeats of the watchdog see traffic. A quiet device
// (fakeOS.quietTun) delivers nothing before its capture routes are added.
func (d *fakeDev) ReadPacket(buf []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, os.ErrClosed
	case <-d.routed:
	}
	select {
	case <-d.closed:
		return 0, os.ErrClosed
	case <-time.After(10 * time.Millisecond):
		buf[0] = 0x45
		return 1, nil
	}
}
func (d *fakeDev) WritePacket(pkt []byte) error { return nil }
func (d *fakeDev) MTU() int                     { return 1500 }
func (d *fakeDev) Addr() netip.Addr             { return netip.MustParseAddr("172.19.0.1") }
func (d *fakeDev) DNSAddr() netip.Addr          { return netip.MustParseAddr("172.19.0.2") }
func (d *fakeDev) LUID() uint64                 { return 0x9000 }
func (d *fakeDev) AddCaptureRoutes() error {
	err := d.os.record("addCaptureRoutes")
	if err == nil {
		d.routeOnce.Do(func() { close(d.routed) })
	}
	return err
}
func (d *fakeDev) RemoveCaptureRoutes() error { return d.os.record("removeCaptureRoutes") }
func (d *fakeDev) Close() error {
	d.os.record("devClose")
	d.closeOnce.Do(func() { close(d.closed) })
	return nil
}

type fakeFW struct {
	os *fakeOS
	mu sync.Mutex
	v6 [][]uint64
}

func (f *fakeFW) SetIPv6Block(luids []uint64) error {
	f.mu.Lock()
	f.v6 = append(f.v6, slices.Clone(luids))
	f.mu.Unlock()
	return f.os.record("setIPv6Block")
}
func (f *fakeFW) Close() error { return f.os.record("fwClose") }

func (f *fakeFW) lastV6() []uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.v6) == 0 {
		return nil
	}
	return f.v6[len(f.v6)-1]
}

type fakeStack struct {
	os        *fakeOS
	dev       netstack.Device
	h         netstack.Handlers
	o         netstack.Options
	closeOnce sync.Once
	closed    chan struct{}
	fail      chan error // a value makes Run return it, like a failed TUN read
}

// Run echoes the device's packets (so both TUN heartbeats beat) until it is
// stopped; like the real stack it returns only once the device is closed.
func (s *fakeStack) Run(ctx context.Context) error {
	s.os.record("stackRun")
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 1500)
		for {
			n, err := s.dev.ReadPacket(buf)
			if err != nil {
				return
			}
			_ = s.dev.WritePacket(buf[:n])
		}
	}()
	select {
	case <-ctx.Done():
	case <-s.closed:
	case err := <-s.fail:
		return err
	}
	<-readDone
	s.os.mu.Lock()
	linger := s.os.stackLinger
	s.os.mu.Unlock()
	time.Sleep(linger)
	return nil
}
func (s *fakeStack) WriteRaw(pkt []byte) error { return nil }
func (s *fakeStack) Close() {
	s.os.record("stackClose")
	s.closeOnce.Do(func() { close(s.closed) })
}

type linkDownCall struct {
	id model.LinkID
	os bool
}

type fakeRelay struct {
	os    *fakeOS
	deps  relay.Deps
	mu    sync.Mutex
	downs []linkDownCall
	// onDown runs inside LinkDown, like the real relay looking up sources and
	// asking the balancer while it resets and moves flows.
	onDown func(id model.LinkID, osEvent bool)
}

func (r *fakeRelay) HandleTCP(*netstack.TCPRequest) {}
func (r *fakeRelay) HandleUDP(*netstack.UDPConn)    {}
func (r *fakeRelay) LinkDown(id model.LinkID, osEvent bool) {
	r.mu.Lock()
	r.downs = append(r.downs, linkDownCall{id, osEvent})
	hook := r.onDown
	r.mu.Unlock()
	if hook != nil {
		hook(id, osEvent)
	}
}
func (r *fakeRelay) Close() { r.os.record("relayClose") }

func (r *fakeRelay) linkDowns() []linkDownCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.downs)
}

type fakeICMP struct{ os *fakeOS }

func (p *fakeICMP) Handle([]byte) {}
func (p *fakeICMP) Close()        { p.os.record("icmpClose") }

// testEngine builds an engine with fakes, a manual clock and a config file in
// a temporary directory.
type testEngine struct {
	*Engine
	os  *fakeOS
	clk *fakeClock
}

func writeConfig(t *testing.T, sources ...model.SourceConfig) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	st := config.NewStore(path)
	cfg := config.Default()
	cfg.Sources = sources
	if err := st.Save(cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	return path
}

func newTest(t *testing.T, f *fakeOS, o Options) *testEngine {
	t.Helper()
	if o.ConfigPath == "" {
		o.ConfigPath = filepath.Join(t.TempDir(), "config.json")
	}
	if o.ExePath == "" {
		o.ExePath = `C:\Program Files\fespeed\fespeed.exe`
	}
	if o.Log == nil {
		o.Log = slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	clk := newClock()
	e, err := newEngine(o, f.system(), clk.Now)
	if err != nil {
		t.Fatalf("newEngine: %v", err)
	}
	t.Cleanup(e.shutdown)
	return &testEngine{Engine: e, os: f, clk: clk}
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Helper()
	w.t.Log(string(p))
	return len(p), nil
}

// pump handles the next loop message (probe round, HTTPS result or burst),
// failing the test when none arrives in time.
func (te *testEngine) pump(t *testing.T) {
	t.Helper()
	select {
	case m := <-te.msgs:
		te.handleMsg(m)
		te.settle()
	case <-time.After(2 * time.Second):
		t.Fatal("no loop message")
	}
}

// pumpBursts handles messages until no burst is running.
func (te *testEngine) pumpBursts(t *testing.T) {
	t.Helper()
	for range 20 {
		busy := false
		for _, rt := range te.rts {
			busy = busy || rt.bursting
		}
		if !busy {
			return
		}
		te.pump(t)
	}
	t.Fatal("bursts did not finish")
}

// round feeds one probe round for a source as if its prober delivered it.
func (te *testEngine) round(t *testing.T, id model.LinkID, o model.RoundOutcome) {
	t.Helper()
	rt := te.rts[id]
	if rt == nil || rt.sess == nil {
		t.Fatalf("no probing session for %s", id)
	}
	ru, foreign := time.Duration(-1), time.Duration(-1)
	if o.RUOK() {
		ru = 20 * time.Millisecond
	}
	if o.ForeignOK() {
		foreign = 40 * time.Millisecond
	}
	te.handleMsg(roundMsg{id: id, gen: rt.sess.gen, r: probe.Round{Link: id, At: te.clk.Now(), Outcome: o, RURTT: ru, ForeignRTT: foreign}})
	te.settle()
}

// roundRTT feeds one probe round whose answered target classes took rtt.
func (te *testEngine) roundRTT(t *testing.T, id model.LinkID, o model.RoundOutcome, rtt time.Duration) {
	t.Helper()
	rt := te.rts[id]
	if rt == nil || rt.sess == nil {
		t.Fatalf("no probing session for %s", id)
	}
	ru, foreign := time.Duration(-1), time.Duration(-1)
	if o.RUOK() {
		ru = rtt
	}
	if o.ForeignOK() {
		foreign = rtt
	}
	te.handleMsg(roundMsg{id: id, gen: rt.sess.gen, r: probe.Round{Link: id, At: te.clk.Now(), Outcome: o, RURTT: ru, ForeignRTT: foreign}})
	te.settle()
}

// start brings sources up: list adapters, run the initial bursts and tick.
func (te *testEngine) start(t *testing.T) {
	t.Helper()
	te.applyConfig()
	te.refreshLinks()
	te.settle()
	te.pumpBursts(t)
	te.tick()
}
