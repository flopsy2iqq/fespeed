package links

import (
	"fmt"
	"net/netip"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/wifi"
)

const gaaFlags = winipcfg.GAAFlagIncludeGateways | winipcfg.GAAFlagIncludeAllInterfaces

// List enumerates the adapters that have IPv4 enabled (loopback excluded) and
// fills every LinkInfo field: kind, IPv4 address and prefix, IPv4 gateway,
// IPv4 DNS servers, connection-specific DNS suffix, HasDefaultRoute (an IPv4
// 0.0.0.0/0 route on the adapter), HasGlobalIPv6, Forwarding, WeakHostSend and
// interface metric (IPv4), SSID and signal for connected Wi-Fi adapters,
// Hidden for known overlays, and the fingerprint from the registry.
//
// DNS holds IPv4 servers only: sources are dialled over IPv4. Wi-Fi details
// and the fingerprint are best effort and stay empty when unavailable.
func List() ([]model.LinkInfo, error) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, gaaFlags)
	if err != nil {
		return nil, fmt.Errorf("links: GetAdaptersAddresses: %w", err)
	}
	defaults, err := defaultRouteLUIDs()
	if err != nil {
		return nil, err
	}
	flags, err := ipv4InterfaceFlags()
	if err != nil {
		return nil, err
	}
	reg := readNetClass()

	out := make([]model.LinkInfo, 0, len(adapters))
	for _, a := range adapters {
		if a.Flags&winipcfg.IPAAFlagIpv4Enabled == 0 || uint32(a.IfType) == ifTypeLoopback {
			continue
		}
		id := model.NormalizeLinkID(a.AdapterName())
		if id == "" {
			continue
		}
		info := adapterInfo(a, id, reg[id])
		info.HasDefaultRoute = defaults[info.LUID]
		if f, ok := flags[info.LUID]; ok {
			info.Forwarding, info.WeakHostSend, info.Metric = f.forwarding, f.weakHostSend, f.metric
		} else {
			info.Metric = a.Ipv4Metric
		}
		if info.Kind == model.KindWiFi {
			if ssid, signal, connected, err := wifi.Current(id); err == nil && connected {
				info.SSID, info.SignalPct = ssid, signal
			}
		}
		out = append(out, info)
	}
	return out, nil
}

// adapterInfo fills the fields that come from one GetAdaptersAddresses entry
// and the registry.
func adapterInfo(a *winipcfg.IPAdapterAddresses, id model.LinkID, r regAdapter) model.LinkInfo {
	alias, desc := a.FriendlyName(), a.Description()
	ifIndex := a.IfIndex
	if ifIndex == 0 {
		ifIndex = a.IPv6IfIndex
	}
	info := model.LinkInfo{
		ID:          id,
		Alias:       alias,
		Description: desc,
		LUID:        uint64(a.LUID),
		IfIndex:     ifIndex,
		IfType:      uint32(a.IfType),
		Kind:        KindOf(uint32(a.IfType), desc, r.componentID),
		OperUp:      a.OperStatus == winipcfg.IfOperStatusUp,
		DNSSuffix:   a.DNSSuffix(),
		Hidden:      IsOverlay(alias, desc, r.componentID),
		Fingerprint: model.Fingerprint{
			ComponentID: r.componentID,
			Description: desc,
			USBVidPid:   usbVidPid(r.deviceInstanceID, r.componentID),
		},
	}

	var addrs []unicastAddr
	for u := a.FirstUnicastAddress; u != nil; u = u.Next {
		if ip := sockaddrAddr(u.Address); ip.IsValid() {
			addrs = append(addrs, unicastAddr{Addr: ip, Bits: int(u.OnLinkPrefixLength), Dad: u.DadState})
		}
	}
	info.IPv4, info.PrefixLen = pickIPv4(addrs)
	info.HasGlobalIPv6 = hasGlobalIPv6(addrs)

	for g := a.FirstGatewayAddress; g != nil; g = g.Next {
		if ip := sockaddrAddr(g.Address); ip.Is4() && !ip.IsUnspecified() {
			info.Gateway = ip
			break
		}
	}
	for d := a.FirstDNSServerAddress; d != nil; d = d.Next {
		if ip := sockaddrAddr(d.Address); ip.Is4() && !ip.IsUnspecified() {
			info.DNS = append(info.DNS, ip)
		}
	}
	return info
}

// sockaddrAddr converts a SOCKET_ADDRESS to an address (IPv4 unmapped).
func sockaddrAddr(sa windows.SocketAddress) netip.Addr {
	if sa.Sockaddr == nil {
		return netip.Addr{}
	}
	ip, ok := netip.AddrFromSlice(sa.IP())
	if !ok {
		return netip.Addr{}
	}
	return ip.Unmap()
}

// defaultRouteLUIDs returns the LUIDs that carry an IPv4 0.0.0.0/0 route.
func defaultRouteLUIDs() (map[uint64]bool, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return nil, fmt.Errorf("links: GetIPForwardTable2: %w", err)
	}
	m := make(map[uint64]bool)
	for i := range rows {
		p := rows[i].DestinationPrefix.Prefix()
		if p.IsValid() && p.Bits() == 0 && p.Addr().Is4() {
			m[uint64(rows[i].InterfaceLUID)] = true
		}
	}
	return m, nil
}

type ifFlags struct {
	forwarding, weakHostSend bool
	metric                   uint32
}

// ipv4InterfaceFlags reads the IPv4 MIB_IPINTERFACE_ROW of every interface.
func ipv4InterfaceFlags() (map[uint64]ifFlags, error) {
	rows, err := winipcfg.GetIPInterfaceTable(windows.AF_INET)
	if err != nil {
		return nil, fmt.Errorf("links: GetIpInterfaceTable: %w", err)
	}
	m := make(map[uint64]ifFlags, len(rows))
	for i := range rows {
		r := &rows[i]
		m[uint64(r.InterfaceLUID)] = ifFlags{forwarding: r.ForwardingEnabled, weakHostSend: r.WeakHostSend, metric: r.Metric}
	}
	return m, nil
}
