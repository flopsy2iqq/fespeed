// Package tun owns the Wintun adapter "fespeed": its fixed GUID, the /30
// subnet, the TUN DNS server address, interface metric 5, the capture routes
// 0.0.0.0/1 and 128.0.0.0/1, the multicast routes on the primary source and
// the cleanup of leftovers after a crash (spec 6.9, 7, 11). A machine-wide
// instance guard keeps a second fespeed process (the service next to
// `fespeed run`) from treating the live routes of the first as leftovers.
//
// The pure parts (subnet choice, route planning) build on every OS; the
// Windows API calls live in *_windows.go files.
package tun

import (
	"errors"
	"net/netip"
)

// ErrOtherInstance is returned while another fespeed process holds the
// guard. Nothing has been changed on the machine then. The text is shown to
// the user as the pause detail.
var ErrOtherInstance = errors.New("уже работает другой экземпляр fespeed (служба или fespeed run), остановите его")

// ErrDriverBroken is returned by Open when Windows has no usable Wintun
// driver package for the adapter: the device fails with problem code 0x1C
// (CM_PROB_FAILED_INSTALL) and wintun.dll reports ERROR_NO_MATCH. Trying
// again changes nothing until the driver is repaired.
var ErrDriverBroken = errors.New("драйвер Wintun повреждён")

const (
	// Name is the adapter name shown in Windows.
	Name = "fespeed"
	// TunnelType is the Wintun tunnel type of the adapter.
	TunnelType = "fespeed"
	// Metric is the IPv4 interface metric of the adapter (spec 6.9).
	Metric = 5
	// MulticastRouteMetric is the route metric of our 224.0.0.0/4 and
	// 255.255.255.255/32 routes on the primary source. The value also marks
	// those routes as ours for cleanup.
	MulticastRouteMetric = 3
	// DefaultMTU is the adapter MTU used when the caller has no better value.
	DefaultMTU = 1500
)

// defaultRouteMetric is the route metric Windows gives its well-known
// on-link multicast and broadcast routes; ours are restored to it.
const defaultRouteMetric = 256

// ringCapacity is the Wintun session ring size (8 MiB).
const ringCapacity = 0x800000

// captureDsts are the two halves of the IPv4 space that send all traffic
// into the adapter while interception is active.
var captureDsts = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/1"),
	netip.MustParsePrefix("128.0.0.0/1"),
}

// multicastDsts keep LAN discovery on the primary source instead of the TUN.
var multicastDsts = []netip.Prefix{
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
}
