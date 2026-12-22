package sysconf

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// These smoke tests only read the system state.

const ifTypeSoftwareLoopback = 24

func loopbackLUID(t *testing.T) uint64 {
	t.Helper()
	rows, err := winipcfg.GetIPInterfaceTable(windows.AF_INET)
	if err != nil {
		t.Fatalf("GetIPInterfaceTable: %v", err)
	}
	for _, r := range rows {
		if uint64(r.InterfaceLUID)>>48 == ifTypeSoftwareLoopback {
			return uint64(r.InterfaceLUID)
		}
	}
	t.Skip("no IPv4 loopback interface found")
	return 0
}

func TestRoutesSmoke(t *testing.T) {
	routes, err := Routes()
	if err != nil {
		t.Fatalf("Routes: %v", err)
	}
	if len(routes) == 0 {
		t.Fatal("Routes returned nothing; at least the loopback routes exist")
	}
	for _, r := range routes {
		if !r.Dest.IsValid() || !r.Dest.Addr().Is4() {
			t.Fatalf("Routes returned a non-IPv4 destination: %+v", r)
		}
		if r.LUID == 0 {
			t.Fatalf("Routes returned a zero LUID: %+v", r)
		}
	}
	lo := loopbackLUID(t)
	localhost := netip.MustParseAddr("127.0.0.1")
	found := false
	for _, r := range routes {
		if r.LUID == lo && r.Dest.Contains(localhost) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no route on the loopback LUID %#x in %+v", lo, routes)
	}
}

func TestInterfaceFlagsLoopback(t *testing.T) {
	flags, err := InterfaceFlags(loopbackLUID(t))
	if err != nil {
		t.Fatalf("InterfaceFlags(loopback): %v", err)
	}
	t.Logf("loopback flags: %+v", flags)
}

func TestInterfaceFlagsUnknownLUID(t *testing.T) {
	if _, err := InterfaceFlags(0x0006_0000_ffff_ff00); err == nil {
		t.Fatal("InterfaceFlags accepted a LUID that does not exist")
	}
}

func TestOtherVPNSmoke(t *testing.T) {
	// Reads the real route table. The verdict depends on this machine (a
	// running fespeed or another full-tunnel VPN owns the path through its
	// /1 routes), so only the call itself is checked; PathOwner's rules are
	// covered by the table tests.
	alias, found, err := OtherVPN(nil, 0)
	if err != nil {
		t.Fatalf("OtherVPN: %v", err)
	}
	t.Logf("OtherVPN(nil, 0) = (%q, %v)", alias, found)
}

func TestSpeedifyConnectedSmoke(t *testing.T) {
	t.Logf("SpeedifyConnected = %v", SpeedifyConnected())
}

func TestMinimizeConnectionsSmoke(t *testing.T) {
	active, err := MinimizeConnections()
	if err != nil {
		t.Logf("MinimizeConnections error (tolerated): %v", err)
		return
	}
	t.Logf("MinimizeConnections = %v", active)
}

func TestFlushDNSProcResolves(t *testing.T) {
	// FlushDNS itself is not called: tests must not touch system state.
	if err := procDnsFlushResolverCache.Find(); err != nil {
		t.Fatalf("dnsapi!DnsFlushResolverCache not found: %v", err)
	}
}

// RestoreMetrics skips only interfaces that are really gone; check that the
// real getter reports a missing LUID in a way interfaceGone recognises.
func TestMetricGetterUnknownLUIDIsGone(t *testing.T) {
	_, err := getIfMetric(0x0006_0000_ffff_ff00)
	if err == nil {
		t.Fatal("getIfMetric accepted a LUID that does not exist")
	}
	if !interfaceGone(err) {
		t.Fatalf("interfaceGone(%v) = false for a LUID that does not exist", err)
	}
	if interfaceGone(windows.ERROR_ACCESS_DENIED) {
		t.Fatal("interfaceGone(ERROR_ACCESS_DENIED) = true")
	}
}

func TestMetricGetterLoopback(t *testing.T) {
	m, err := getIfMetric(loopbackLUID(t))
	if err != nil {
		t.Fatalf("getIfMetric(loopback): %v", err)
	}
	if m.GUID == "" {
		t.Fatalf("getIfMetric(loopback) returned no GUID: %+v", m)
	}
	t.Logf("loopback metric: %+v", m)
}
