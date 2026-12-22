package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

func TestDNSDialHelpersPickSources(t *testing.T) {
	f, te := twoSources(t, true)
	te.start(t)
	dst := netip.MustParseAddrPort("77.88.8.8:53")

	// Primary for local names, whatever the balancer's S.
	te.dialPrimary(context.Background(), "udp", dst)
	if got := f.dials[len(f.dials)-1]; got != "udp "+string(guidEth)+" 77.88.8.8:53" {
		t.Fatalf("primary dial %q", got)
	}
	if got := te.primaryDNS(); !slices.Equal(got, ethInfo().DNS) {
		t.Fatalf("primary DNS %v", got)
	}
	if got := te.localSuffixes(); !slices.Equal(got, []string{"lan"}) {
		t.Fatalf("suffixes %v", got)
	}

	// Best: S when it is Up.
	s := te.bal.Sensitive()
	te.dialBest(context.Background(), "tcp", dst)
	if got := f.dials[len(f.dials)-1]; got != "tcp "+string(s)+" 77.88.8.8:53" {
		t.Fatalf("best dial %q, S %s", got, s)
	}
	if ip, ok := te.icmpSource(netip.MustParseAddr("8.8.8.8")); !ok || ip != te.rts[s].link.IPv4 {
		t.Fatalf("icmp source %v %v", ip, ok)
	}

	// The primary is gone: local names fall back to the best source.
	f.setInfos(phoneInfo())
	te.refreshLinks()
	te.settle()
	te.dialPrimary(context.Background(), "udp", dst)
	if got := f.dials[len(f.dials)-1]; got != "udp "+string(guidPhone)+" 77.88.8.8:53" {
		t.Fatalf("primary fallback %q", got)
	}

	// Limited is used only when nothing is Up.
	for range 3 {
		te.clk.Add(time.Second)
		te.round(t, guidPhone, model.RoundNone)
	}
	if _, err := te.dialBest(context.Background(), "udp", dst); err != errNoSource {
		t.Fatalf("no source: %v", err)
	}
	if _, ok := te.icmpSource(netip.MustParseAddr("8.8.8.8")); ok {
		t.Fatal("ICMP source without a usable source")
	}
}

func TestWatchdogProbeOnlyWhileIntercepting(t *testing.T) {
	f, te := twoSources(t, true)
	var asked []netip.AddrPort
	f.wdQuery = func(_ context.Context, server netip.AddrPort) error {
		asked = append(asked, server)
		return nil
	}
	if err := te.watchdogProbe(context.Background()); err != nil || len(asked) != 0 {
		t.Fatalf("probe without interception: %v %v", err, asked)
	}
	te.start(t)
	if err := te.watchdogProbe(context.Background()); err != nil || len(asked) != 1 || asked[0] != netip.MustParseAddrPort("172.19.0.2:53") {
		t.Fatalf("probe %v %v", err, asked)
	}
	te.stopInterception()
	te.watchdogProbe(context.Background())
	if len(asked) != 1 {
		t.Fatal("probe after stop")
	}
}

func TestCandidatesCancelledCheckIsNotCached(t *testing.T) {
	f := newFakeOS(ethInfo())
	te := newTest(t, f, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := te.Handle(ctx, model.CmdSourcesCands, json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	f.internet[guidEth] = true
	out, err := te.Handle(context.Background(), model.CmdSourcesCands, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cs := out.([]model.Candidate); len(cs) != 1 || !cs[0].Internet || f.checks != 2 {
		t.Fatalf("candidates %+v after %d checks", cs, f.checks)
	}
}

// TestICMPSourceLocalDestUsesPrimary: ping and tracert choose their source
// as a sensitive flow does (spec 6.11), so a private destination behind the
// home router goes from the primary like ReasonLocal TCP and UDP, even while
// S is another source; it falls back to S only when the primary is Down.
func TestICMPSourceLocalDestUsesPrimary(t *testing.T) {
	f, te := twoSources(t, true)
	// Ethernet (primary) is Limited, so S is the phone.
	f.burst[guidEth] = []model.RoundOutcome{model.RoundRUOnly, model.RoundNone, model.RoundRUOnly}
	te.start(t)
	if s := te.bal.Sensitive(); s != guidPhone {
		t.Fatalf("S %s, want the phone", s)
	}
	local := netip.MustParseAddr("192.168.0.10")
	if ip, ok := te.icmpSource(local); !ok || ip != ethInfo().IPv4 {
		t.Fatalf("ICMP source for %s: %v %v, want the primary %s", local, ip, ok, ethInfo().IPv4)
	}
	if ip, ok := te.icmpSource(netip.MustParseAddr("8.8.8.8")); !ok || ip != phoneInfo().IPv4 {
		t.Fatalf("ICMP source for 8.8.8.8: %v %v, want S %s", ip, ok, phoneInfo().IPv4)
	}

	// The primary is Down: any destination goes from S.
	for range 3 {
		te.clk.Add(time.Second)
		te.round(t, guidEth, model.RoundNone)
	}
	if st := te.rts[guidEth].m.State(); st != model.StateDown {
		t.Fatalf("primary %v, want down", st)
	}
	if ip, ok := te.icmpSource(local); !ok || ip != phoneInfo().IPv4 {
		t.Fatalf("ICMP source for %s with the primary Down: %v %v", local, ip, ok)
	}
}

// pipeClosed reports whether c, one end of a net.Pipe, was closed.
func pipeClosed(c net.Conn) bool {
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Millisecond))
	_, err := c.Write([]byte{0})
	return errors.Is(err, io.ErrClosedPipe)
}

// TestDNSUpstreamConnsFollowBestSource: the DoH connection is pooled, so the
// DNS proxy keeps using the source it was dialled through. When the best
// source changes (here S is removed through sources.set while it stays
// plugged in), the engine closes the upstream connections on the old source,
// so the next query dials through the new one (spec 6.9).
func TestDNSUpstreamConnsFollowBestSource(t *testing.T) {
	f, te := twoSources(t, true)
	f.pipeDials = true
	// Ethernet is Limited, so S and the best source are the phone.
	f.burst[guidEth] = []model.RoundOutcome{model.RoundRUOnly, model.RoundNone, model.RoundRUOnly}
	te.start(t)
	doh := netip.MustParseAddrPort("1.1.1.1:443")
	oldConn, err := te.dialBest(context.Background(), "tcp", doh)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.dials[len(f.dials)-1]; got != "tcp "+string(guidPhone)+" 1.1.1.1:443" {
		t.Fatalf("DoH dial %q, want through the phone", got)
	}
	// Local names through the primary are per query and stay untouched.
	primConn, err := te.dialPrimary(context.Background(), "udp", netip.MustParseAddrPort("192.168.1.1:53"))
	if err != nil {
		t.Fatal(err)
	}
	te.settle()
	if pipeClosed(oldConn) {
		t.Fatal("the upstream connection was closed while its source stayed best")
	}

	if _, err := te.Handle(context.Background(), model.CmdSourcesSet, raw(t, model.SourcesSetArgs{Sources: []model.SourceSelection{{GUID: guidEth, Enabled: true, Primary: true}}})); err != nil {
		t.Fatal(err)
	}
	te.applyConfig()
	te.refreshLinks()
	te.settle()
	if !pipeClosed(oldConn) {
		t.Fatal("the DoH connection through the removed source is still open")
	}
	if pipeClosed(primConn) {
		t.Fatal("a primary connection was closed")
	}
	newConn, err := te.dialBest(context.Background(), "tcp", doh)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.dials[len(f.dials)-1]; got != "tcp "+string(guidEth)+" 1.1.1.1:443" {
		t.Fatalf("DoH redial %q, want through Ethernet", got)
	}
	te.settle()
	if pipeClosed(newConn) {
		t.Fatal("the new upstream connection was closed")
	}

	// Teardown closes what is left.
	te.stopInterception()
	if !pipeClosed(newConn) {
		t.Fatal("upstream connection open after teardown")
	}
}

// TestLateDNSDialThroughOldSourceIsDropped: the HTTP transport detaches its
// dials, so a dial that started through the old best source and finished
// after the switch would be pooled; the engine closes it instead.
func TestLateDNSDialThroughOldSourceIsDropped(t *testing.T) {
	f, te := twoSources(t, true)
	f.pipeDials = true
	f.burst[guidEth] = []model.RoundOutcome{model.RoundRUOnly, model.RoundNone, model.RoundRUOnly}
	te.start(t)
	// While the dial through the phone is in flight, the phone goes Down and
	// the loop settles.
	f.onDial = func(string, dialer.Link) {
		f.mu.Lock()
		f.onDial = nil
		f.mu.Unlock()
		for range 3 {
			te.clk.Add(time.Second)
			te.round(t, guidPhone, model.RoundNone)
		}
	}
	c, err := te.dialBest(context.Background(), "tcp", netip.MustParseAddrPort("1.1.1.1:443"))
	if err == nil {
		defer c.Close()
		if !pipeClosed(c) {
			t.Fatal("a dial through the old best source finished after the switch and was kept")
		}
	}
	if got := f.dials[len(f.dials)-1]; got != "tcp "+string(guidPhone)+" 1.1.1.1:443" {
		t.Fatalf("dial %q, want the one through the phone", got)
	}
	if ls, ok := te.bestSource(); !ok || ls.link.ID != guidEth {
		t.Fatalf("best source %+v %v, want Ethernet", ls.link, ok)
	}
}
