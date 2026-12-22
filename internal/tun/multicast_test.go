package tun

import (
	"net/netip"
	"reflect"
	"testing"
)

var (
	mcast = netip.MustParsePrefix("224.0.0.0/4")
	bcast = netip.MustParsePrefix("255.255.255.255/32")
	onLnk = netip.IPv4Unspecified()
)

func TestMulticastDestinations(t *testing.T) {
	want := []netip.Prefix{mcast, bcast}
	if !reflect.DeepEqual(multicastDsts, want) {
		t.Fatalf("multicastDsts = %v, want %v", multicastDsts, want)
	}
}

func TestPlanSetMulticastLowersWellKnownRoutes(t *testing.T) {
	// Windows keeps on-link 224.0.0.0/4 and 255.255.255.255/32 routes with
	// metric 256 on every interface; ours lowers them on the primary.
	rows := []routeRow{
		{LUID: 1, Dst: mcast, NextHop: onLnk, Metric: 256},
		{LUID: 1, Dst: bcast, NextHop: onLnk, Metric: 256},
		{LUID: 2, Dst: mcast, NextHop: onLnk, Metric: 256},
	}
	got := planSetMulticast(rows, 1)
	want := []routeOp{
		{Kind: opSetMetric, LUID: 1, Dst: mcast, Metric: MulticastRouteMetric},
		{Kind: opSetMetric, LUID: 1, Dst: bcast, Metric: MulticastRouteMetric},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plan = %+v\nwant %+v", got, want)
	}
}

func TestPlanSetMulticastAddsMissingRoutes(t *testing.T) {
	got := planSetMulticast(nil, 7)
	want := []routeOp{
		{Kind: opAdd, LUID: 7, Dst: mcast, Metric: MulticastRouteMetric},
		{Kind: opAdd, LUID: 7, Dst: bcast, Metric: MulticastRouteMetric},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plan = %+v\nwant %+v", got, want)
	}
}

func TestPlanSetMulticastMovesFromOldPrimary(t *testing.T) {
	rows := []routeRow{
		{LUID: 1, Dst: mcast, NextHop: onLnk, Metric: MulticastRouteMetric},
		{LUID: 1, Dst: bcast, NextHop: onLnk, Metric: MulticastRouteMetric},
		{LUID: 2, Dst: mcast, NextHop: onLnk, Metric: 256},
		{LUID: 2, Dst: bcast, NextHop: onLnk, Metric: MulticastRouteMetric}, // already ours
	}
	got := planSetMulticast(rows, 2)
	want := []routeOp{
		{Kind: opSetMetric, LUID: 1, Dst: mcast, Metric: defaultRouteMetric},
		{Kind: opSetMetric, LUID: 1, Dst: bcast, Metric: defaultRouteMetric},
		{Kind: opSetMetric, LUID: 2, Dst: mcast, Metric: MulticastRouteMetric},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plan = %+v\nwant %+v", got, want)
	}
}

func TestPlanSetMulticastIgnoresForeignRoutes(t *testing.T) {
	rows := []routeRow{
		// A gateway route to multicast and other destinations are not ours.
		{LUID: 3, Dst: mcast, NextHop: netip.MustParseAddr("192.168.1.1"), Metric: MulticastRouteMetric},
		{LUID: 3, Dst: netip.MustParsePrefix("10.0.0.0/8"), NextHop: onLnk, Metric: MulticastRouteMetric},
		{LUID: 1, Dst: mcast, NextHop: onLnk, Metric: MulticastRouteMetric},
		{LUID: 1, Dst: bcast, NextHop: onLnk, Metric: MulticastRouteMetric},
	}
	if got := planSetMulticast(rows, 1); len(got) != 0 {
		t.Fatalf("plan = %+v, want nothing", got)
	}
}

func TestPlanClearMulticast(t *testing.T) {
	rows := []routeRow{
		{LUID: 1, Dst: mcast, NextHop: onLnk, Metric: MulticastRouteMetric},
		{LUID: 1, Dst: bcast, NextHop: onLnk, Metric: 256},
		{LUID: 4, Dst: bcast, NextHop: onLnk, Metric: MulticastRouteMetric},
		{LUID: 5, Dst: mcast, NextHop: netip.MustParseAddr("10.0.0.1"), Metric: MulticastRouteMetric},
		{LUID: 6, Dst: netip.MustParsePrefix("0.0.0.0/0"), NextHop: onLnk, Metric: MulticastRouteMetric},
	}
	got := planClearMulticast(rows)
	want := []routeOp{
		{Kind: opSetMetric, LUID: 1, Dst: mcast, Metric: defaultRouteMetric},
		{Kind: opSetMetric, LUID: 4, Dst: bcast, Metric: defaultRouteMetric},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plan = %+v\nwant %+v", got, want)
	}
}

func TestCaptureDestinations(t *testing.T) {
	want := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")}
	if !reflect.DeepEqual(captureDsts, want) {
		t.Fatalf("captureDsts = %v, want %v", captureDsts, want)
	}
}

func TestConstants(t *testing.T) {
	if Name != "fespeed" || TunnelType != "fespeed" || Metric != 5 || MulticastRouteMetric != 3 || DefaultMTU != 1500 {
		t.Fatalf("constants: %q %q %d %d %d", Name, TunnelType, Metric, MulticastRouteMetric, DefaultMTU)
	}
}
