package wfp

import (
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"testing"

	"github.com/tailscale/wf"
)

var quietLog = slog.New(slog.NewTextHandler(io.Discard, nil))

// fakeSession records what Firewall installs instead of talking to the BFE.
type fakeSession struct {
	mu        sync.Mutex
	providers []*wf.Provider
	sublayers []*wf.Sublayer
	rules     map[wf.RuleID]*wf.Rule
	order     []wf.RuleID
	closed    int
	failAdd   func(r *wf.Rule) error
	failDel   func(id wf.RuleID) error
}

func (s *fakeSession) AddProvider(p *wf.Provider) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.providers = append(s.providers, p)
	return nil
}

func (s *fakeSession) AddSublayer(sl *wf.Sublayer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sublayers = append(s.sublayers, sl)
	return nil
}

func (s *fakeSession) AddRule(r *wf.Rule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failAdd != nil {
		if err := s.failAdd(r); err != nil {
			return err
		}
	}
	if r.ID == (wf.RuleID{}) {
		return errors.New("zero rule ID")
	}
	if _, dup := s.rules[r.ID]; dup {
		return errors.New("FWP_E_ALREADY_EXISTS")
	}
	s.rules[r.ID] = r
	s.order = append(s.order, r.ID)
	return nil
}

func (s *fakeSession) DeleteRule(id wf.RuleID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failDel != nil {
		if err := s.failDel(id); err != nil {
			return err
		}
	}
	if _, ok := s.rules[id]; !ok {
		return errors.New("FWP_E_FILTER_NOT_FOUND")
	}
	delete(s.rules, id)
	return nil
}

func (s *fakeSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed++
	return nil
}

func (s *fakeSession) snapshot() []*wf.Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*wf.Rule, 0, len(s.rules))
	for _, id := range s.order {
		if r, ok := s.rules[id]; ok {
			out = append(out, r)
		}
	}
	return out
}

func (s *fakeSession) closeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

const (
	testApp     = `C:\Program Files\fespeed\fespeed.exe`
	testAppID   = `\device\harddiskvolume3\program files\fespeed\fespeed.exe`
	testTunLUID = uint64(0x0035_0000_0900_0000)
	luidEth     = uint64(0x0006_0000_0100_0000)
	luidMobile  = uint64(0x0006_0000_0200_0000)
	luidWifi    = uint64(0x0047_0000_0300_0000)
)

// installFake makes Open use a fake session and a fake app ID lookup.
func installFake(t *testing.T) (*fakeSession, *int) {
	t.Helper()
	s := &fakeSession{rules: map[wf.RuleID]*wf.Rule{}}
	opened := 0
	oldOpen, oldAppID := openSession, appIDOf
	openSession = func() (session, error) {
		opened++
		return s, nil
	}
	appIDOf = func(path string) (string, error) {
		if path != testApp {
			return "", errors.New("file not found")
		}
		return testAppID, nil
	}
	t.Cleanup(func() { openSession, appIDOf = oldOpen, oldAppID })
	return s, &opened
}

func cond(r *wf.Rule, field wf.FieldID) (*wf.Match, int) {
	var found *wf.Match
	n := 0
	for _, m := range r.Conditions {
		if m.Field == field {
			found = m
			n++
		}
	}
	return found, n
}

func rulesOn(rules []*wf.Rule, layer wf.LayerID) []*wf.Rule {
	var out []*wf.Rule
	for _, r := range rules {
		if r.Layer == layer {
			out = append(out, r)
		}
	}
	return out
}

func TestOpenInstallsProviderAndSublayers(t *testing.T) {
	s, _ := installFake(t)
	fw, err := Open(testApp, testTunLUID, quietLog)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer fw.Close()
	if len(s.providers) != 1 || s.providers[0].ID != providerID || s.providers[0].Persistent {
		t.Fatalf("providers = %+v, want one non-persistent provider %v", s.providers, providerID)
	}
	if len(s.sublayers) != 2 {
		t.Fatalf("sublayers = %d, want 2", len(s.sublayers))
	}
	ids := map[wf.SublayerID]bool{}
	for _, sl := range s.sublayers {
		if sl.Provider != providerID || sl.Persistent {
			t.Fatalf("sublayer %+v: want provider %v and not persistent", sl, providerID)
		}
		ids[sl.ID] = true
	}
	if !ids[sublayerDNS] || !ids[sublayerIPv6] {
		t.Fatalf("sublayers %v, want %v and %v", ids, sublayerDNS, sublayerIPv6)
	}
}

func TestOpenInstallsDNSRules(t *testing.T) {
	s, _ := installFake(t)
	fw, err := Open(testApp, testTunLUID, quietLog)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer fw.Close()

	rules := s.snapshot()
	if len(rules) != 6 {
		t.Fatalf("Open installed %d rules, want 6", len(rules))
	}
	for _, layer := range []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6} {
		onLayer := rulesOn(rules, layer)
		if len(onLayer) != 3 {
			t.Fatalf("layer %v has %d rules, want 3", layer, len(onLayer))
		}
		var block, tunPermit, appPermit *wf.Rule
		for _, r := range onLayer {
			if r.Sublayer != sublayerDNS || r.Provider != providerID || r.Persistent {
				t.Fatalf("rule %q: sublayer %v provider %v persistent %v", r.Name, r.Sublayer, r.Provider, r.Persistent)
			}
			switch {
			case r.Action == wf.ActionBlock:
				block = r
			case r.Action == wf.ActionPermit && len(r.Conditions) == 1:
				appPermit = r
			case r.Action == wf.ActionPermit:
				tunPermit = r
			}
		}
		if block == nil || tunPermit == nil || appPermit == nil {
			t.Fatalf("layer %v: missing block/tun permit/app permit: %+v", layer, onLayer)
		}

		// BLOCK remote port 53 unless loopback, no protocol condition.
		if block.Weight != 1 {
			t.Errorf("block weight = %d, want 1", block.Weight)
		}
		if m, n := cond(block, wf.FieldIPRemotePort); n != 1 || m.Op != wf.MatchTypeEqual || m.Value != uint16(53) {
			t.Errorf("block port condition = %+v (count %d)", m, n)
		}
		if m, n := cond(block, wf.FieldFlags); n != 1 || m.Op != wf.MatchTypeFlagsNoneSet || m.Value != wf.ConditionFlagIsLoopback {
			t.Errorf("block loopback condition = %+v (count %d)", m, n)
		}
		if _, n := cond(block, wf.FieldIPProtocol); n != 0 {
			t.Errorf("block has a protocol condition")
		}
		if len(block.Conditions) != 2 {
			t.Errorf("block has %d conditions, want 2", len(block.Conditions))
		}

		// PERMIT port 53 on the TUN interface, above the block.
		if tunPermit.Weight != 10 {
			t.Errorf("tun permit weight = %d, want 10", tunPermit.Weight)
		}
		if m, n := cond(tunPermit, wf.FieldIPRemotePort); n != 1 || m.Value != uint16(53) {
			t.Errorf("tun permit port condition = %+v (count %d)", m, n)
		}
		if m, n := cond(tunPermit, wf.FieldIPLocalInterface); n != 1 || m.Op != wf.MatchTypeEqual || m.Value != testTunLUID {
			t.Errorf("tun permit interface condition = %+v (count %d)", m, n)
		}

		// PERMIT our own executable, above everything.
		if appPermit.Weight != 15 {
			t.Errorf("app permit weight = %d, want 15", appPermit.Weight)
		}
		if m, n := cond(appPermit, wf.FieldALEAppID); n != 1 || m.Op != wf.MatchTypeEqual || m.Value != testAppID {
			t.Errorf("app permit condition = %+v (count %d)", m, n)
		}
	}
	seen := map[wf.RuleID]bool{}
	for _, r := range rules {
		if seen[r.ID] {
			t.Fatalf("duplicate rule ID %v", r.ID)
		}
		seen[r.ID] = true
	}
}

func TestOpenRejectsBadArguments(t *testing.T) {
	_, opened := installFake(t)
	if _, err := Open("", testTunLUID, nil); err == nil {
		t.Error("Open accepted an empty app path")
	}
	if _, err := Open(testApp, 0, nil); err == nil {
		t.Error("Open accepted TUN LUID 0")
	}
	if _, err := Open(`C:\missing.exe`, testTunLUID, nil); err == nil {
		t.Error("Open accepted an app path without an app ID")
	}
	if *opened != 0 {
		t.Fatalf("a WFP session was opened %d times for bad arguments", *opened)
	}
}

func TestOpenFailureClosesSession(t *testing.T) {
	s, _ := installFake(t)
	n := 0
	s.failAdd = func(*wf.Rule) error {
		n++
		if n == 4 {
			return errors.New("access denied")
		}
		return nil
	}
	if _, err := Open(testApp, testTunLUID, quietLog); err == nil {
		t.Fatal("Open succeeded although adding a rule failed")
	}
	if c := s.closeCount(); c != 1 {
		t.Fatalf("session closed %d times after a failed Open, want 1", c)
	}
}

func TestOpenSessionError(t *testing.T) {
	installFake(t)
	openSession = func() (session, error) { return nil, errors.New("BFE not running") }
	if _, err := Open(testApp, testTunLUID, quietLog); err == nil {
		t.Fatal("Open succeeded although the session could not be opened")
	}
}

var wantIPv6Allowed = []netip.Prefix{
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("::1/128"),
}

func checkIPv6Rules(t *testing.T, rules []*wf.Rule, luids []uint64) {
	t.Helper()
	var v6 []*wf.Rule
	for _, r := range rules {
		if r.Sublayer == sublayerIPv6 {
			v6 = append(v6, r)
		}
	}
	if len(luids) == 0 {
		if len(v6) != 0 {
			t.Fatalf("%d IPv6 rules left, want none", len(v6))
		}
		return
	}
	if want := 2 * (len(wantIPv6Allowed) + len(luids)); len(v6) != want {
		t.Fatalf("%d IPv6 rules, want %d", len(v6), want)
	}
	for _, layer := range []wf.LayerID{wf.LayerALEAuthConnectV6, wf.LayerALEAuthRecvAcceptV6} {
		var blocked []uint64
		var permitted []string
		for _, r := range rulesOn(v6, layer) {
			if r.Provider != providerID || r.Persistent {
				t.Fatalf("rule %q: provider %v persistent %v", r.Name, r.Provider, r.Persistent)
			}
			if len(r.Conditions) != 1 {
				t.Fatalf("rule %q has %d conditions, want 1", r.Name, len(r.Conditions))
			}
			m := r.Conditions[0]
			switch r.Action {
			case wf.ActionBlock:
				if r.Weight != 1 || m.Field != wf.FieldIPLocalInterface || m.Op != wf.MatchTypeEqual {
					t.Fatalf("bad block rule %+v / %+v", r, m)
				}
				blocked = append(blocked, m.Value.(uint64))
			case wf.ActionPermit:
				if r.Weight != 10 || m.Field != wf.FieldIPRemoteAddress || m.Op != wf.MatchTypeEqual {
					t.Fatalf("bad permit rule %+v / %+v", r, m)
				}
				permitted = append(permitted, m.Value.(netip.Prefix).String())
			default:
				t.Fatalf("unexpected action %v", r.Action)
			}
		}
		sort.Slice(blocked, func(i, j int) bool { return blocked[i] < blocked[j] })
		want := append([]uint64(nil), luids...)
		sort.Slice(want, func(i, j int) bool { return want[i] < want[j] })
		if len(blocked) != len(want) {
			t.Fatalf("layer %v blocks %v, want %v", layer, blocked, want)
		}
		for i := range want {
			if blocked[i] != want[i] {
				t.Fatalf("layer %v blocks %v, want %v", layer, blocked, want)
			}
		}
		sort.Strings(permitted)
		wantP := []string{"::1/128", "fe80::/10", "ff00::/8"}
		if len(permitted) != 3 || permitted[0] != wantP[0] || permitted[1] != wantP[1] || permitted[2] != wantP[2] {
			t.Fatalf("layer %v permits %v, want %v", layer, permitted, wantP)
		}
	}
}

func countDNSRules(rules []*wf.Rule) int {
	n := 0
	for _, r := range rules {
		if r.Sublayer == sublayerDNS {
			n++
		}
	}
	return n
}

func TestSetIPv6BlockReplacesRules(t *testing.T) {
	s, _ := installFake(t)
	fw, err := Open(testApp, testTunLUID, quietLog)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()

	if err := fw.SetIPv6Block([]uint64{luidEth, luidMobile, luidEth, 0}); err != nil {
		t.Fatalf("SetIPv6Block: %v", err)
	}
	checkIPv6Rules(t, s.snapshot(), []uint64{luidEth, luidMobile})

	if err := fw.SetIPv6Block([]uint64{luidWifi}); err != nil {
		t.Fatalf("SetIPv6Block: %v", err)
	}
	checkIPv6Rules(t, s.snapshot(), []uint64{luidWifi})

	if err := fw.SetIPv6Block(nil); err != nil {
		t.Fatalf("SetIPv6Block(nil): %v", err)
	}
	checkIPv6Rules(t, s.snapshot(), nil)
	if n := countDNSRules(s.snapshot()); n != 6 {
		t.Fatalf("DNS rules = %d after IPv6 changes, want 6", n)
	}
}

func TestSetIPv6BlockFailureKeepsOldRules(t *testing.T) {
	s, _ := installFake(t)
	fw, err := Open(testApp, testTunLUID, quietLog)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	if err := fw.SetIPv6Block([]uint64{luidEth}); err != nil {
		t.Fatal(err)
	}
	n := 0
	s.mu.Lock()
	s.failAdd = func(*wf.Rule) error {
		n++
		if n == 5 {
			return errors.New("transaction timeout")
		}
		return nil
	}
	s.mu.Unlock()
	if err := fw.SetIPv6Block([]uint64{luidMobile, luidWifi}); err == nil {
		t.Fatal("SetIPv6Block succeeded although adding a rule failed")
	}
	checkIPv6Rules(t, s.snapshot(), []uint64{luidEth})

	s.mu.Lock()
	s.failAdd = nil
	s.mu.Unlock()
	if err := fw.SetIPv6Block([]uint64{luidMobile}); err != nil {
		t.Fatalf("SetIPv6Block after a failure: %v", err)
	}
	checkIPv6Rules(t, s.snapshot(), []uint64{luidMobile})
}

// When adding fails and the rollback cannot delete the rules already added,
// those rules must still be tracked so the next call removes them; otherwise
// they block IPv6 on interfaces that are no longer managed until Close.
func TestSetIPv6BlockFailedRollbackIsRetried(t *testing.T) {
	s, _ := installFake(t)
	fw, err := Open(testApp, testTunLUID, quietLog)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	if err := fw.SetIPv6Block([]uint64{luidEth}); err != nil {
		t.Fatal(err)
	}
	n := 0
	s.mu.Lock()
	s.failAdd = func(*wf.Rule) error {
		n++
		if n == 5 {
			return errors.New("transaction timeout")
		}
		return nil
	}
	s.failDel = func(wf.RuleID) error { return errors.New("BFE busy") }
	s.mu.Unlock()
	if err := fw.SetIPv6Block([]uint64{luidMobile, luidWifi}); err == nil {
		t.Fatal("SetIPv6Block succeeded although adding a rule failed")
	}

	s.mu.Lock()
	s.failAdd, s.failDel = nil, nil
	s.mu.Unlock()
	if err := fw.SetIPv6Block([]uint64{luidMobile}); err != nil {
		t.Fatalf("SetIPv6Block after a failed rollback: %v", err)
	}
	checkIPv6Rules(t, s.snapshot(), []uint64{luidMobile})
}

// connAttempt is one connection as the ALE connect or accept layer sees it.
type connAttempt struct {
	name     string
	layer    wf.LayerID
	appID    string
	localIf  uint64
	remote   netip.Addr
	port     uint16
	loopback bool
	want     wf.Action
}

// verdict arbitrates rules the way the base filtering engine does for
// terminating filters: in each sublayer the matching rule with the highest
// weight decides, and a block from any sublayer beats soft permits.
func verdict(t *testing.T, rules []*wf.Rule, c connAttempt) wf.Action {
	t.Helper()
	best := map[wf.SublayerID]*wf.Rule{}
	for _, r := range rules {
		if r.Layer != c.layer || !matchesAll(t, r, c) {
			continue
		}
		if b, ok := best[r.Sublayer]; !ok || r.Weight > b.Weight {
			best[r.Sublayer] = r
		}
	}
	for _, r := range best {
		if r.Action == wf.ActionBlock {
			return wf.ActionBlock
		}
	}
	return wf.ActionPermit
}

func matchesAll(t *testing.T, r *wf.Rule, c connAttempt) bool {
	t.Helper()
	for _, m := range r.Conditions {
		var ok bool
		switch {
		case m.Field == wf.FieldIPRemotePort && m.Op == wf.MatchTypeEqual:
			ok = m.Value.(uint16) == c.port
		case m.Field == wf.FieldIPLocalInterface && m.Op == wf.MatchTypeEqual:
			ok = m.Value.(uint64) == c.localIf
		case m.Field == wf.FieldALEAppID && m.Op == wf.MatchTypeEqual:
			ok = m.Value.(string) == c.appID
		case m.Field == wf.FieldIPRemoteAddress && m.Op == wf.MatchTypeEqual:
			ok = m.Value.(netip.Prefix).Contains(c.remote)
		case m.Field == wf.FieldFlags && m.Op == wf.MatchTypeFlagsNoneSet:
			var set wf.ConditionFlag
			if c.loopback {
				set = wf.ConditionFlagIsLoopback
			}
			ok = set&m.Value.(wf.ConditionFlag) == 0
		default:
			t.Fatalf("rule %q: condition %v %v not modelled by the test", r.Name, m.Field, m.Op)
		}
		if !ok {
			return false
		}
	}
	return true
}

// TestFilterVerdicts checks the outcome of the installed rules for the
// connections spec 6.9 and 6.10 talk about, not just their layout.
func TestFilterVerdicts(t *testing.T) {
	s, _ := installFake(t)
	fw, err := Open(testApp, testTunLUID, quietLog)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	if err := fw.SetIPv6Block([]uint64{luidEth, luidMobile}); err != nil {
		t.Fatal(err)
	}
	const (
		browser      = `\device\harddiskvolume3\browser.exe`
		luidLoopback = uint64(0x0018_0000_0000_0000)
		luidRadmin   = uint64(0x0006_0000_0800_0000)
	)
	v4, v6, in6 := wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6, wf.LayerALEAuthRecvAcceptV6
	addr := netip.MustParseAddr
	block, permit := wf.ActionBlock, wf.ActionPermit
	tests := []connAttempt{
		{"DNS through a source", v4, browser, luidEth, addr("8.8.8.8"), 53, false, block},
		{"DNS through Radmin", v4, browser, luidRadmin, addr("26.0.0.1"), 53, false, block},
		{"DNS to the TUN server", v4, browser, testTunLUID, addr("172.19.0.2"), 53, false, permit},
		{"DNS over loopback", v4, browser, luidLoopback, addr("127.0.0.1"), 53, true, permit},
		{"fespeed DNS through a source", v4, testAppID, luidEth, addr("192.168.3.1"), 53, false, permit},
		{"HTTPS through a source", v4, browser, luidEth, addr("8.8.8.8"), 443, false, permit},
		{"IPv6 DNS through a source", v6, browser, luidEth, addr("2001:4860:4860::8888"), 53, false, block},
		{"IPv6 DNS to a link-local resolver", v6, browser, luidEth, addr("fe80::1"), 53, false, block},
		{"global IPv6 through a source", v6, browser, luidMobile, addr("2001:db8::1"), 443, false, block},
		{"global IPv6 from fespeed through a source", v6, testAppID, luidEth, addr("2001:db8::1"), 443, false, block},
		{"link-local IPv6 through a source", v6, browser, luidEth, addr("fe80::1"), 445, false, permit},
		{"multicast IPv6 through a source", v6, browser, luidEth, addr("ff02::fb"), 5353, false, permit},
		{"global IPv6 through another adapter", v6, browser, luidRadmin, addr("2001:db8::1"), 443, false, permit},
		{"IPv6 loopback", v6, browser, luidLoopback, addr("::1"), 8080, true, permit},
		{"inbound global IPv6 on a source", in6, browser, luidEth, addr("2001:db8::5"), 50000, false, block},
		{"inbound link-local IPv6 on a source", in6, browser, luidEth, addr("fe80::5"), 50000, false, permit},
	}
	rules := s.snapshot()
	for _, tc := range tests {
		if got := verdict(t, rules, tc); got != tc.want {
			t.Errorf("%s: verdict %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestDNSVerdictFollowsTheRoute pins down that the DNS rules decide by the
// interface the route picks, not by the resolver address. A resolver that is
// on-link on a source (the router 192.168.3.1, ZeroTier's 192.168.3.109) is
// reached over the source's /24 route, never through the TUN, so the query is
// blocked while interception is on, like Radmin and ZeroTier DNS (spec 6.9).
// A public resolver named explicitly (nslookup ya.ru 8.8.8.8) follows the /1
// routes into the TUN and is permitted, so dnsproxy answers it. If the router
// is ever to be answered by dnsproxy, routing must put it on the TUN (a /32 in
// package tun); the TUN permit then covers it without a change here.
func TestDNSVerdictFollowsTheRoute(t *testing.T) {
	s, _ := installFake(t)
	fw, err := Open(testApp, testTunLUID, quietLog)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	const nslookup = `\device\harddiskvolume3\windows\system32\nslookup.exe`
	v4 := wf.LayerALEAuthConnectV4
	addr := netip.MustParseAddr
	block, permit := wf.ActionBlock, wf.ActionPermit
	tests := []connAttempt{
		{"on-link router DNS over the source route", v4, nslookup, luidEth, addr("192.168.3.1"), 53, false, block},
		{"on-link ZeroTier DNS over the source route", v4, nslookup, luidEth, addr("192.168.3.109"), 53, false, block},
		{"on-link router DNS from a second source", v4, nslookup, luidMobile, addr("192.168.2.1"), 53, false, block},
		{"explicit public resolver over the /1 routes", v4, nslookup, testTunLUID, addr("8.8.8.8"), 53, false, permit},
		{"router DNS over a TUN host route", v4, nslookup, testTunLUID, addr("192.168.3.1"), 53, false, permit},
		{"dnsproxy local names to the router", v4, testAppID, luidEth, addr("192.168.3.1"), 53, false, permit},
		{"router web UI over the source route", v4, nslookup, luidEth, addr("192.168.3.1"), 80, false, permit},
	}
	rules := s.snapshot()
	for _, tc := range tests {
		if got := verdict(t, rules, tc); got != tc.want {
			t.Errorf("%s: verdict %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	s, _ := installFake(t)
	fw, err := Open(testApp, testTunLUID, quietLog)
	if err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := fw.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if c := s.closeCount(); c != 1 {
		t.Fatalf("session closed %d times, want 1", c)
	}
	if err := fw.SetIPv6Block([]uint64{luidEth}); err == nil {
		t.Fatal("SetIPv6Block succeeded after Close")
	}
}

func TestSetIPv6BlockConcurrent(t *testing.T) {
	s, _ := installFake(t)
	fw, err := Open(testApp, testTunLUID, quietLog)
	if err != nil {
		t.Fatal(err)
	}
	defer fw.Close()
	sets := [][]uint64{{luidEth}, {luidMobile}, {luidEth, luidWifi}, nil}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if err := fw.SetIPv6Block(sets[i%len(sets)]); err != nil {
				t.Errorf("SetIPv6Block: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if err := fw.SetIPv6Block([]uint64{luidWifi}); err != nil {
		t.Fatal(err)
	}
	checkIPv6Rules(t, s.snapshot(), []uint64{luidWifi})
	if n := countDNSRules(s.snapshot()); n != 6 {
		t.Fatalf("DNS rules = %d, want 6", n)
	}
}
