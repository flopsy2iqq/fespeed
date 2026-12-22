//go:build windows

package engine

import (
	"log/slog"
	"net/netip"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/flopsy2iqq/fespeed/internal/icmpproxy"
	"github.com/flopsy2iqq/fespeed/internal/links"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/procmap"
	"github.com/flopsy2iqq/fespeed/internal/sysconf"
	"github.com/flopsy2iqq/fespeed/internal/tun"
	"github.com/flopsy2iqq/fespeed/internal/wfp"
	"github.com/flopsy2iqq/fespeed/internal/wifi"
)

// defaultSystem binds the real Windows implementations.
func defaultSystem() system {
	s := portableSystem()
	s.listLinks = links.List
	s.watchLinks = func() (linkWatcher, error) {
		w, err := links.Watch()
		if err != nil {
			return nil, err
		}
		return w, nil
	}
	s.interfaceFlags = sysconf.InterfaceFlags
	s.otherVPN = sysconf.OtherVPN
	s.hardwareInterface = func(luid uint64) (bool, error) {
		row, err := winipcfg.LUID(luid).Interface()
		if err != nil {
			return false, err
		}
		return row.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface != 0, nil
	}
	s.speedifyConnected = sysconf.SpeedifyConnected
	s.minimizeConnections = sysconf.MinimizeConnections
	s.equalMetrics = sysconf.EqualMetrics
	s.flushDNS = sysconf.FlushDNS
	s.tunCleanup = tun.Cleanup
	s.chooseSubnet = tun.ChooseSubnet
	s.openTun = func(prefix netip.Prefix) (tunDevice, error) {
		d, err := tun.Open(prefix, tun.DefaultMTU)
		if err != nil {
			return nil, err
		}
		return d, nil
	}
	s.setMulticastRoutes = tun.SetMulticastRoutes
	s.clearMulticastRoutes = tun.ClearMulticastRoutes
	s.openFirewall = func(appPath string, tunLUID uint64, log *slog.Logger) (firewall, error) {
		f, err := wfp.Open(appPath, tunLUID, log)
		if err != nil {
			return nil, err
		}
		return f, nil
	}
	s.newICMP = func(write func([]byte) error, source func(netip.Addr) (netip.Addr, bool), log *slog.Logger) icmpProxy {
		return icmpproxy.New(write, source, log)
	}
	s.newProcLookup = func() func(model.Proto, uint16) string {
		m := procmap.New()
		return func(proto model.Proto, port uint16) string {
			exe, _, ok := m.Lookup(proto, port)
			if !ok {
				return ""
			}
			return exe
		}
	}
	s.processes = procmap.Processes
	s.wifiNetworks = wifi.Networks
	s.wifiConnect = wifi.Connect
	return s
}
