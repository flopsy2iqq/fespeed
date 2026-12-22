package sysconf

import (
	"net/netip"
	"testing"
)

const (
	luidEth    uint64 = 0x0006_0000_0100_0000
	luidMobile uint64 = 0x0006_0000_0200_0000
	luidTun    uint64 = 0x0035_0000_0900_0000
	luidWG     uint64 = 0x0035_0000_0700_0000
	luidRadmin uint64 = 0x0006_0000_0800_0000
	luidSplit  uint64 = 0x0035_0000_0600_0000
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func defaultTargetsForTest() []netip.Addr {
	return []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("77.88.8.8"),
		netip.MustParseAddr("8.8.8.8"),
	}
}

// physical returns the routes of a typical two-source machine: Ethernet
// (interface metric 25) and a USB phone (interface metric 35), both with a
// default route, plus on-link subnets.
func physical() []Route {
	return []Route{
		{Dest: pfx("0.0.0.0/0"), LUID: luidEth, RouteMetric: 0, IfMetric: 25},
		{Dest: pfx("192.168.1.0/24"), LUID: luidEth, RouteMetric: 256, IfMetric: 25},
		{Dest: pfx("0.0.0.0/0"), LUID: luidMobile, RouteMetric: 0, IfMetric: 35},
		{Dest: pfx("192.168.42.0/24"), LUID: luidMobile, RouteMetric: 256, IfMetric: 35},
		{Dest: pfx("127.0.0.0/8"), LUID: 0x0018_0000_0000_0000, RouteMetric: 256, IfMetric: 75},
	}
}

func TestPathOwner(t *testing.T) {
	managed := []uint64{luidEth, luidMobile}
	tests := []struct {
		name        string
		routes      []Route
		own         uint64
		wantLUID    uint64
		wantForeign bool
	}{
		{
			name:     "only physical routes: the lowest metric source owns the path",
			routes:   physical(),
			wantLUID: luidEth,
		},
		{
			name: "own TUN /1 routes are ignored",
			routes: append(physical(),
				Route{Dest: pfx("0.0.0.0/1"), LUID: luidTun, RouteMetric: 0, IfMetric: 5},
				Route{Dest: pfx("128.0.0.0/1"), LUID: luidTun, RouteMetric: 0, IfMetric: 5},
			),
			own:      luidTun,
			wantLUID: luidEth,
		},
		{
			name: "WireGuard /0 with a lower metric is foreign",
			routes: append(physical(),
				Route{Dest: pfx("0.0.0.0/0"), LUID: luidWG, RouteMetric: 0, IfMetric: 5},
			),
			wantLUID:    luidWG,
			wantForeign: true,
		},
		{
			name: "Radmin /0 with metric 9256 is not foreign",
			routes: append(physical(),
				Route{Dest: pfx("0.0.0.0/0"), LUID: luidRadmin, RouteMetric: 9000, IfMetric: 256},
				Route{Dest: pfx("26.0.0.0/8"), LUID: luidRadmin, RouteMetric: 0, IfMetric: 9256},
			),
			wantLUID: luidEth,
		},
		{
			name: "high metric /1 route still carries the path and is foreign",
			routes: append(physical(),
				Route{Dest: pfx("0.0.0.0/1"), LUID: luidRadmin, RouteMetric: 0, IfMetric: 9256},
			),
			wantLUID:    luidRadmin,
			wantForeign: true,
		},
		{
			name: "/1 split VPN is foreign",
			routes: append(physical(),
				Route{Dest: pfx("0.0.0.0/1"), LUID: luidSplit, RouteMetric: 0, IfMetric: 1},
				Route{Dest: pfx("128.0.0.0/1"), LUID: luidSplit, RouteMetric: 0, IfMetric: 1},
			),
			wantLUID:    luidSplit,
			wantForeign: true,
		},
		{
			name: "split VPN that only covers a later target is foreign",
			routes: append(physical(),
				Route{Dest: pfx("8.8.8.0/24"), LUID: luidSplit, RouteMetric: 0, IfMetric: 1},
			),
			wantLUID:    luidSplit,
			wantForeign: true,
		},
		{
			name: "equal metric tie prefers the managed source",
			routes: append(physical(),
				Route{Dest: pfx("0.0.0.0/0"), LUID: luidWG, RouteMetric: 0, IfMetric: 25},
			),
			wantLUID: luidEth,
		},
		{
			name: "managed source with a more specific route is not foreign",
			routes: append(physical(),
				Route{Dest: pfx("0.0.0.0/1"), LUID: luidMobile, RouteMetric: 0, IfMetric: 35},
				Route{Dest: pfx("128.0.0.0/1"), LUID: luidMobile, RouteMetric: 0, IfMetric: 35},
			),
			wantLUID: luidMobile,
		},
		{
			name: "no managed default route: nothing is judged foreign",
			routes: []Route{
				{Dest: pfx("0.0.0.0/0"), LUID: luidRadmin, RouteMetric: 9000, IfMetric: 256},
			},
			wantLUID: luidRadmin,
		},
		{
			name:     "no route at all",
			routes:   nil,
			wantLUID: 0,
		},
		{
			name: "IPv6 routes never match IPv4 targets",
			routes: append(physical(),
				Route{Dest: pfx("::/0"), LUID: luidWG, RouteMetric: 0, IfMetric: 1},
			),
			wantLUID: luidEth,
		},
		{
			name: "metric sums do not overflow",
			routes: append(physical(),
				Route{Dest: pfx("0.0.0.0/0"), LUID: luidWG, RouteMetric: 0xFFFFFFFF, IfMetric: 0xFFFFFFFF},
			),
			wantLUID: luidEth,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			luid, foreign := PathOwner(tc.routes, managed, tc.own, defaultTargetsForTest())
			if luid != tc.wantLUID || foreign != tc.wantForeign {
				t.Fatalf("PathOwner = (%#x, %v), want (%#x, %v)", luid, foreign, tc.wantLUID, tc.wantForeign)
			}
		})
	}
}

func TestPathOwnerNoTargets(t *testing.T) {
	luid, foreign := PathOwner(physical(), []uint64{luidEth}, 0, nil)
	if luid != 0 || foreign {
		t.Fatalf("PathOwner with no targets = (%#x, %v), want (0, false)", luid, foreign)
	}
}

func TestDefaultTargets(t *testing.T) {
	want := defaultTargetsForTest()
	if len(OtherVPNTargets) != len(want) {
		t.Fatalf("OtherVPNTargets = %v, want %v", OtherVPNTargets, want)
	}
	for i := range want {
		if OtherVPNTargets[i] != want[i] {
			t.Fatalf("OtherVPNTargets = %v, want %v", OtherVPNTargets, want)
		}
	}
}

func TestSpeedifyMatch(t *testing.T) {
	v4 := netip.MustParseAddr("10.202.0.2")
	v6 := netip.MustParseAddr("fe80::1")
	tests := []struct {
		desc  string
		up    bool
		addrs []netip.Addr
		want  bool
	}{
		{"Speedify Virtual Adapter", true, []netip.Addr{v4}, true},
		{"SPEEDIFY virtual adapter", true, []netip.Addr{v6, v4}, true},
		{"Speedify Virtual Adapter", false, []netip.Addr{v4}, false},
		{"Speedify Virtual Adapter", true, []netip.Addr{v6}, false},
		{"Speedify Virtual Adapter", true, nil, false},
		{"Intel(R) Ethernet Connection", true, []netip.Addr{v4}, false},
	}
	for _, tc := range tests {
		if got := speedifyMatch(tc.desc, tc.up, tc.addrs); got != tc.want {
			t.Errorf("speedifyMatch(%q, %v, %v) = %v, want %v", tc.desc, tc.up, tc.addrs, got, tc.want)
		}
	}
}
