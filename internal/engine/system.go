package engine

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/netstack"
	"github.com/flopsy2iqq/fespeed/internal/probe"
	"github.com/flopsy2iqq/fespeed/internal/relay"
	"github.com/flopsy2iqq/fespeed/internal/sysconf"
)

// The engine talks to every OS-facing component through these small
// interfaces, so tests can run the whole orchestration with fakes.

// tunDevice is the open TUN adapter (*tun.Device).
type tunDevice interface {
	netstack.Device
	Addr() netip.Addr
	DNSAddr() netip.Addr
	LUID() uint64
	AddCaptureRoutes() error
	RemoveCaptureRoutes() error
	Close() error
}

// firewall is the dynamic WFP session (*wfp.Firewall).
type firewall interface {
	SetIPv6Block(luids []uint64) error
	Close() error
}

// netStack is the userspace stack (*netstack.Stack).
type netStack interface {
	Run(ctx context.Context) error
	WriteRaw(pkt []byte) error
	Close()
}

// flowRelay forwards the flows of the stack (*relay.Relay).
type flowRelay interface {
	HandleTCP(req *netstack.TCPRequest)
	HandleUDP(c *netstack.UDPConn)
	LinkDown(id model.LinkID, osEvent bool)
	Close()
}

// icmpProxy answers ping and tracert (*icmpproxy.Proxy).
type icmpProxy interface {
	Handle(pkt []byte)
	Close()
}

// prober probes one source (*probe.Prober).
type prober interface {
	Run(ctx context.Context)
	Burst(ctx context.Context, n int, gap time.Duration) []model.RoundOutcome
}

// linkWatcher reports adapter, address and route changes (*links.Watcher).
type linkWatcher interface {
	Changes() <-chan struct{}
	Close() error
}

// system holds every call the engine makes into the operating system and the
// constructors of the components that need one. defaultSystem binds the real
// packages; tests substitute fakes.
type system struct {
	// Adapters and probes.
	listLinks     func() ([]model.LinkInfo, error)
	watchLinks    func() (linkWatcher, error)
	newProber     func(l dialer.Link, onRound func(probe.Round), onHTTPS func(probe.HTTPSResult), log *slog.Logger) prober
	checkInternet func(ctx context.Context, l dialer.Link) bool
	// measureDownload is the speed measurement of a source (spec 6.3,
	// "Замер"): the receive rate in bits/s of a short download through it.
	measureDownload func(ctx context.Context, l dialer.Link, maxBytes int64, maxTime time.Duration) (float64, error)

	// Network configuration checks.
	interfaceFlags      func(luid uint64) (sysconf.IfFlags, error)
	otherVPN            func(managed []uint64, own uint64) (alias string, found bool, err error)
	hardwareInterface   func(luid uint64) (bool, error) // MIB_IF_ROW2 HardwareInterface flag
	speedifyConnected   func() bool
	minimizeConnections func() (bool, error)
	equalMetrics        func(luids []uint64) bool
	flushDNS            func() error

	// Interception (spec 7).
	tunCleanup           func() error
	chooseSubnet         func() (netip.Prefix, error)
	openTun              func(prefix netip.Prefix) (tunDevice, error)
	setMulticastRoutes   func(primaryLUID uint64) error
	clearMulticastRoutes func() error
	openFirewall         func(appPath string, tunLUID uint64, log *slog.Logger) (firewall, error)
	newStack             func(dev netstack.Device, h netstack.Handlers, o netstack.Options) (netStack, error)
	newRelay             func(d relay.Deps) flowRelay
	newICMP              func(write func(pkt []byte) error, source func(dst netip.Addr) (netip.Addr, bool), log *slog.Logger) icmpProxy

	// Commands.
	newProcLookup func() func(proto model.Proto, localPort uint16) string
	processes     func() ([]model.ProcessInfo, error)
	wifiNetworks  func(id model.LinkID) ([]model.WifiNetwork, error)
	wifiConnect   func(id model.LinkID, profile string) error

	// Sockets through a source, the watchdog probe and the stall exit.
	dialTCP       func(ctx context.Context, l dialer.Link, dst netip.AddrPort) (net.Conn, error)
	dialUDP       func(ctx context.Context, l dialer.Link, dst netip.AddrPort) (net.Conn, error)
	watchdogQuery func(ctx context.Context, server netip.AddrPort) error
	exit          func(code int)

	// Files: moveAside renames a broken config.json out of the way and
	// returns the new name.
	moveAside func(path string, now time.Time) (string, error)
}

// errUnsupported is returned by the OS calls on systems other than Windows.
var errUnsupported = errors.New("engine: not supported on this operating system")

// portableSystem binds the components that build on every OS; the OS calls
// fail with errUnsupported until a platform file fills them in.
func portableSystem() system {
	fail := func() error { return errUnsupported }
	return system{
		listLinks:  func() ([]model.LinkInfo, error) { return nil, errUnsupported },
		watchLinks: func() (linkWatcher, error) { return nil, errUnsupported },
		newProber: func(l dialer.Link, onRound func(probe.Round), onHTTPS func(probe.HTTPSResult), log *slog.Logger) prober {
			return probe.New(l, onRound, onHTTPS, log)
		},
		checkInternet:        probe.Check,
		measureDownload:      probe.MeasureDownload,
		interfaceFlags:       func(uint64) (sysconf.IfFlags, error) { return sysconf.IfFlags{}, errUnsupported },
		otherVPN:             func([]uint64, uint64) (string, bool, error) { return "", false, errUnsupported },
		hardwareInterface:    func(uint64) (bool, error) { return false, errUnsupported },
		speedifyConnected:    func() bool { return false },
		minimizeConnections:  func() (bool, error) { return false, errUnsupported },
		equalMetrics:         func([]uint64) bool { return false },
		flushDNS:             fail,
		tunCleanup:           fail,
		chooseSubnet:         func() (netip.Prefix, error) { return netip.Prefix{}, errUnsupported },
		openTun:              func(netip.Prefix) (tunDevice, error) { return nil, errUnsupported },
		setMulticastRoutes:   func(uint64) error { return errUnsupported },
		clearMulticastRoutes: fail,
		openFirewall: func(string, uint64, *slog.Logger) (firewall, error) {
			return nil, errUnsupported
		},
		newStack: func(dev netstack.Device, h netstack.Handlers, o netstack.Options) (netStack, error) {
			s, err := netstack.New(dev, h, o)
			if err != nil {
				return nil, err
			}
			return s, nil
		},
		newRelay: func(d relay.Deps) flowRelay { return relay.New(d) },
		newICMP: func(func([]byte) error, func(netip.Addr) (netip.Addr, bool), *slog.Logger) icmpProxy {
			return dropICMP{}
		},
		newProcLookup: func() func(model.Proto, uint16) string {
			return func(model.Proto, uint16) string { return "" }
		},
		processes:    func() ([]model.ProcessInfo, error) { return nil, errUnsupported },
		wifiNetworks: func(model.LinkID) ([]model.WifiNetwork, error) { return nil, errUnsupported },
		wifiConnect:  func(model.LinkID, string) error { return errUnsupported },
		dialTCP: func(ctx context.Context, l dialer.Link, dst netip.AddrPort) (net.Conn, error) {
			c, err := dialer.DialTCP(ctx, l, dst)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		dialUDP: func(ctx context.Context, l dialer.Link, dst netip.AddrPort) (net.Conn, error) {
			c, err := dialer.DialUDP(ctx, l, dst)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		watchdogQuery: queryWatchdogName,
		exit:          exitProcess,
		moveAside:     moveAside,
	}
}

// dropICMP drops every echo request.
type dropICMP struct{}

func (dropICMP) Handle([]byte) {}
func (dropICMP) Close()        {}
