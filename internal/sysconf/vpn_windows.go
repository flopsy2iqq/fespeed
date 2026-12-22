package sysconf

import (
	"fmt"
	"net/netip"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Routes returns the IPv4 routes of the active store (GetIpForwardTable2)
// joined with the IPv4 metric of their interface. Routes on interfaces that
// have no IPv4 interface row or are not connected are left out: Windows does
// not use them.
func Routes() ([]Route, error) {
	ifs, err := winipcfg.GetIPInterfaceTable(windows.AF_INET)
	if err != nil {
		return nil, fmt.Errorf("sysconf: interface table: %w", err)
	}
	type ifInfo struct {
		metric    uint32
		connected bool
	}
	byLUID := make(map[winipcfg.LUID]ifInfo, len(ifs))
	for i := range ifs {
		byLUID[ifs[i].InterfaceLUID] = ifInfo{metric: ifs[i].Metric, connected: ifs[i].Connected}
	}

	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return nil, fmt.Errorf("sysconf: route table: %w", err)
	}
	routes := make([]Route, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		info, ok := byLUID[r.InterfaceLUID]
		if !ok || !info.connected {
			continue
		}
		dest := r.DestinationPrefix.Prefix()
		if !dest.IsValid() || !dest.Addr().Is4() {
			continue
		}
		routes = append(routes, Route{
			Dest:        dest.Masked(),
			LUID:        uint64(r.InterfaceLUID),
			RouteMetric: r.Metric,
			IfMetric:    info.metric,
		})
	}
	return routes, nil
}

// OtherVPN reports whether another interface owns the path to
// OtherVPNTargets (spec 7, pause "other-vpn"): Routes, then PathOwner with
// managed (the enabled sources) and own (the TUN, 0 when it is closed).
// alias is the owner's interface alias, or its LUID in hex when the alias
// cannot be read.
func OtherVPN(managed []uint64, own uint64) (alias string, found bool, err error) {
	routes, err := Routes()
	if err != nil {
		return "", false, err
	}
	luid, foreign := PathOwner(routes, managed, own, OtherVPNTargets)
	if !foreign {
		return "", false, nil
	}
	return interfaceAlias(luid), true, nil
}

func interfaceAlias(luid uint64) string {
	row, err := winipcfg.LUID(luid).Interface()
	if err == nil {
		if a := row.Alias(); a != "" {
			return a
		}
	}
	return fmt.Sprintf("%#x", luid)
}

// SpeedifyConnected reports whether an adapter whose description contains
// "Speedify" is up with an IPv4 address. Errors read as false.
func SpeedifyConnected() bool {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_INET,
		winipcfg.GAAFlagSkipAnycast|winipcfg.GAAFlagSkipMulticast|winipcfg.GAAFlagSkipDNSServer)
	if err != nil {
		return false
	}
	for _, a := range adapters {
		var addrs []netip.Addr
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if ip, ok := netip.AddrFromSlice(u.Address.IP()); ok {
				addrs = append(addrs, ip.Unmap())
			}
		}
		if speedifyMatch(a.Description(), a.OperStatus == winipcfg.IfOperStatusUp, addrs) {
			return true
		}
	}
	return false
}
