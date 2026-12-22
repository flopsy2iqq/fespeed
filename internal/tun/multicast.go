package tun

import (
	"net/netip"
	"slices"
)

// Windows keeps an on-link 224.0.0.0/4 and 255.255.255.255/32 route with
// route metric 256 on every IPv4 interface, the TUN included. Because the TUN
// interface metric is 5, its copies would win and LAN discovery (SSDP, LLMNR,
// LAN games) would vanish into the TUN. We therefore lower the metric of the
// primary source's copies to MulticastRouteMetric, adding them only when
// missing, and restore metric 256 instead of deleting them: deleting a
// well-known route would break discovery on that adapter until it
// reconnects, and a metric-256 on-link route is exactly what Windows creates
// anyway. Routes with metric MulticastRouteMetric are recognised as ours.

// routeRow is the part of an IPv4 route row the multicast planning needs.
type routeRow struct {
	LUID    uint64
	Dst     netip.Prefix
	NextHop netip.Addr
	Metric  uint32
}

type opKind int

const (
	// opSetMetric changes the metric of an existing route.
	opSetMetric opKind = iota
	// opAdd creates an on-link route.
	opAdd
)

// routeOp is one change to the route table.
type routeOp struct {
	Kind   opKind
	LUID   uint64
	Dst    netip.Prefix
	Metric uint32
}

// isMulticastRow reports whether r is an on-link route to one of
// multicastDsts.
func isMulticastRow(r routeRow) bool {
	if r.NextHop.IsValid() && !r.NextHop.IsUnspecified() {
		return false
	}
	return slices.Contains(multicastDsts, r.Dst.Masked())
}

// isOurs reports whether r is one of our lowered multicast routes.
func isOurs(r routeRow) bool {
	return isMulticastRow(r) && r.Metric == MulticastRouteMetric
}

// planSetMulticast returns the changes that leave our multicast routes on
// the primary interface only.
func planSetMulticast(rows []routeRow, primary uint64) []routeOp {
	var ops []routeOp
	for _, r := range rows {
		if isOurs(r) && r.LUID != primary {
			ops = append(ops, routeOp{Kind: opSetMetric, LUID: r.LUID, Dst: r.Dst.Masked(), Metric: defaultRouteMetric})
		}
	}
	for _, dst := range multicastDsts {
		idx := slices.IndexFunc(rows, func(r routeRow) bool {
			return r.LUID == primary && isMulticastRow(r) && r.Dst.Masked() == dst
		})
		switch {
		case idx < 0:
			ops = append(ops, routeOp{Kind: opAdd, LUID: primary, Dst: dst, Metric: MulticastRouteMetric})
		case rows[idx].Metric != MulticastRouteMetric:
			ops = append(ops, routeOp{Kind: opSetMetric, LUID: primary, Dst: dst, Metric: MulticastRouteMetric})
		}
	}
	return ops
}

// planClearMulticast returns the changes that restore every multicast route
// we lowered, on any interface.
func planClearMulticast(rows []routeRow) []routeOp {
	var ops []routeOp
	for _, r := range rows {
		if isOurs(r) {
			ops = append(ops, routeOp{Kind: opSetMetric, LUID: r.LUID, Dst: r.Dst.Masked(), Metric: defaultRouteMetric})
		}
	}
	return ops
}
