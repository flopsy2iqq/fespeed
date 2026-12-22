package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// ChooseSubnet collects every IPv4 route destination and unicast address
// prefix on the machine and calls PickSubnet. Rows of an adapter with our
// GUID (a leftover of a previous run) are ignored, and so are routes shorter
// than /8 (default and split-default routes cover everything).
func ChooseSubnet() (netip.Prefix, error) {
	var own winipcfg.LUID
	guid := GUID
	if luid, err := winipcfg.LUIDFromGUID(&guid); err == nil {
		own = luid
	}
	routeTab, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("tun: read routes: %w", err)
	}
	addrTab, err := winipcfg.GetUnicastIPAddressTable(windows.AF_INET)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("tun: read addresses: %w", err)
	}
	var routes, addrs []netip.Prefix
	for i := range routeTab {
		r := &routeTab[i]
		if own != 0 && r.InterfaceLUID == own {
			continue
		}
		routes = append(routes, r.DestinationPrefix.Prefix())
	}
	for i := range addrTab {
		a := &addrTab[i]
		if own != 0 && a.InterfaceLUID == own {
			continue
		}
		addr := a.Address.Addr()
		if !addr.Is4() {
			continue
		}
		addrs = append(addrs, netip.PrefixFrom(addr, int(a.OnLinkPrefixLength)))
	}
	return PickSubnet(subnetConflicts(routes, addrs))
}

// The route-table calls of Cleanup and the multicast functions are
// variables so tests can see what those functions would change without
// changing the machine.
var (
	readRoutes           = readRouteRows
	applyRoutes          = applyRouteOps
	deleteLeftoverRoutes = deleteLeftoverCaptureRoutes
)

// multicastMu serialises the read-plan-apply cycles of SetMulticastRoutes
// and ClearMulticastRoutes, so two calls never plan on the same snapshot of
// the route table.
var multicastMu sync.Mutex

// SetMulticastRoutes puts 224.0.0.0/4 and 255.255.255.255/32 (next hop
// 0.0.0.0, metric MulticastRouteMetric, active store only) on the primary
// source and restores our routes on every other interface first. Windows
// already keeps such on-link routes with metric 256 on each interface, so
// the existing row is lowered rather than duplicated. It changes nothing and
// returns ErrOtherInstance while another fespeed process holds the instance
// guard.
func SetMulticastRoutes(primaryLUID uint64) error {
	if primaryLUID == 0 {
		return errors.New("tun: set multicast routes: no primary interface")
	}
	if err := ClaimInstance(); err != nil {
		return err
	}
	multicastMu.Lock()
	defer multicastMu.Unlock()
	rows, err := readRoutes()
	if err != nil {
		return err
	}
	return applyRoutes(planSetMulticast(rows, primaryLUID))
}

// ClearMulticastRoutes undoes SetMulticastRoutes on any interface: every
// 224.0.0.0/4 and 255.255.255.255/32 on-link route with metric
// MulticastRouteMetric gets the Windows default metric 256 back. The
// well-known rows themselves are kept; deleting them would break LAN
// discovery on that adapter until it reconnects. It changes nothing and
// returns ErrOtherInstance while another fespeed process holds the instance
// guard: its metric-3 routes are live, not leftovers.
func ClearMulticastRoutes() error {
	if err := ClaimInstance(); err != nil {
		return err
	}
	return clearMulticastRoutes()
}

// clearMulticastRoutes is ClearMulticastRoutes for a caller that holds the
// instance guard.
func clearMulticastRoutes() error {
	multicastMu.Lock()
	defer multicastMu.Unlock()
	rows, err := readRoutes()
	if err != nil {
		return err
	}
	return applyRoutes(planClearMulticast(rows))
}

// readRouteRows returns the IPv4 route table.
func readRouteRows() ([]routeRow, error) {
	tab, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return nil, fmt.Errorf("tun: read routes: %w", err)
	}
	rows := make([]routeRow, 0, len(tab))
	for i := range tab {
		r := &tab[i]
		rows = append(rows, routeRow{
			LUID:    uint64(r.InterfaceLUID),
			Dst:     r.DestinationPrefix.Prefix(),
			NextHop: r.NextHop.Addr(),
			Metric:  r.Metric,
		})
	}
	return rows, nil
}

// applyRouteOps runs every operation and returns the joined errors.
func applyRouteOps(ops []routeOp) error {
	var errs []error
	for _, op := range ops {
		luid := winipcfg.LUID(op.LUID)
		var err error
		switch op.Kind {
		case opAdd:
			err = luid.AddRoute(op.Dst, netip.IPv4Unspecified(), op.Metric)
			if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
				err = setRouteMetric(luid, op.Dst, op.Metric)
			}
		case opSetMetric:
			err = setRouteMetric(luid, op.Dst, op.Metric)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("tun: route %v on %#x metric %d: %w", op.Dst, op.LUID, op.Metric, err))
		}
	}
	return errors.Join(errs...)
}

// setRouteMetric changes the metric of the on-link route to dst. When the
// row cannot be changed in place it is replaced by an equal one with the new
// metric.
func setRouteMetric(luid winipcfg.LUID, dst netip.Prefix, metric uint32) error {
	row, err := luid.Route(dst, netip.IPv4Unspecified())
	if err != nil {
		if isNotFound(err) {
			return luid.AddRoute(dst, netip.IPv4Unspecified(), metric)
		}
		return err
	}
	if row.Metric == metric {
		return nil
	}
	row.Metric = metric
	if err := row.Set(); err == nil {
		return nil
	} else if delErr := row.Delete(); delErr != nil && !isNotFound(delErr) {
		return errors.Join(err, delErr)
	}
	return luid.AddRoute(dst, netip.IPv4Unspecified(), metric)
}

// deleteRoutes deletes the on-link routes to dsts; missing routes are fine.
func deleteRoutes(luid winipcfg.LUID, dsts []netip.Prefix) error {
	var errs []error
	for _, dst := range dsts {
		if err := luid.DeleteRoute(dst, netip.IPv4Unspecified()); err != nil && !isNotFound(err) {
			errs = append(errs, fmt.Errorf("tun: delete route %v: %w", dst, err))
		}
	}
	return errors.Join(errs...)
}
