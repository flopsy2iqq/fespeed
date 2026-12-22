package tun

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"github.com/flopsy2iqq/fespeed/internal/setuplock"
)

// GUID is fixed so restarts reuse one adapter identity and NLA profile.
var GUID = windows.GUID{Data1: 0x6b1d3f2a, Data2: 0x4c5e, Data3: 0x4f6a, Data4: [8]byte{0x9b, 0x7c, 0x1d, 0x2e, 0x3f, 0x40, 0x51, 0x62}}

// tunAdapter is the part of wintun.Adapter that Open uses; tests fake it.
type tunAdapter interface {
	adapterCloser
	LUID() uint64
	StartSession(capacity uint32) (wintun.Session, error)
}

// The calls behind acquireAdapter; tests replace them.
var (
	openAdapter = func(name string) (tunAdapter, error) {
		a, err := wintun.OpenAdapter(name)
		if err != nil {
			return nil, err
		}
		return a, nil
	}
	createAdapter = func(name, tunnelType string, guid *windows.GUID) (tunAdapter, error) {
		a, err := wintun.CreateAdapter(name, tunnelType, guid)
		if err != nil {
			return nil, err
		}
		return a, nil
	}
	adapterGUID = func(a tunAdapter) (*windows.GUID, error) { return winipcfg.LUID(a.LUID()).GUID() }
	withSetup   = setuplock.Do
)

// acquireAdapter opens the fespeed adapter when Windows still has it and
// creates it otherwise, one fespeed process at a time. It never removes the
// Wintun driver, whatever goes wrong: WARP, Proton VPN and others use the same
// driver package.
func acquireAdapter() (tunAdapter, error) {
	var adapter tunAdapter
	err := withSetup(func() error {
		a, err := openAdapter(Name)
		if err == nil {
			if id, err := adapterGUID(a); err == nil && *id == GUID {
				adapter = a
				return nil
			}
			closeAdapter(a) // another program's adapter of the same name
		}
		// Usually ERROR_NOT_FOUND. After any other failure there is no adapter
		// to use either, and CreateAdapter replaces a broken one.
		guid := GUID
		a, err = createAdapter(Name, TunnelType, &guid)
		if errors.Is(err, windows.ERROR_NO_MATCH) {
			return fmt.Errorf("tun: create adapter: %w (0x1C): %w", ErrDriverBroken, err)
		}
		if err != nil {
			return fmt.Errorf("tun: create adapter: %w", err)
		}
		adapter = a
		return nil
	})
	if err != nil {
		return nil, err
	}
	return adapter, nil
}

// ringSession is the part of wintun.Session the Device uses; tests fake it.
type ringSession interface {
	ReceivePacket() ([]byte, error)
	ReleaseReceivePacket(packet []byte)
	AllocateSendPacket(size int) ([]byte, error)
	SendPacket(packet []byte)
	ReadWaitEvent() windows.Handle
	End()
}

// adapterCloser closes (and so removes) the Wintun adapter.
type adapterCloser interface {
	Close() error
}

// Device is an open Wintun adapter with a running session. ReadPacket,
// WritePacket and the route methods are safe for concurrent use; Close
// unblocks a pending ReadPacket.
type Device struct {
	sess     ringSession
	adapter  adapterCloser
	readWait windows.Handle
	// closeEvent is a manual-reset event set by Close to wake ReadPacket.
	closeEvent windows.Handle

	prefix  netip.Prefix
	addr    netip.Addr
	dnsAddr netip.Addr
	luid    uint64
	mtu     int

	// mu is held for reading by every call that touches the session and for
	// writing by Close, so the session never ends under a running call.
	mu      sync.RWMutex
	closed  bool // guarded by mu
	closing atomic.Bool
	once    sync.Once
}

// Open creates the adapter and configures it (spec 6.9, 7 step 3):
// ClaimInstance (ErrOtherInstance, with nothing changed, while another
// fespeed process holds the guard); Cleanup();
// acquireAdapter (open the adapter, or create it); IPv4 address = first host
// of prefix; IPv4 interface row with UseAutomaticMetric=false, Metric=5,
// NLMTU=mtu, router discovery disabled; no IPv6 address; DNS server = second
// host via SetInterfaceDnsSettings (name server only, no suffix);
// StartSession(8 MiB). On any error the adapter is closed again.
func Open(prefix netip.Prefix, mtu int) (*Device, error) {
	tunAddr, dnsAddr, err := hosts(prefix)
	if err != nil {
		return nil, err
	}
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	if err := ClaimInstance(); err != nil {
		return nil, err
	}
	cleanupErr := Cleanup()

	adapter, err := acquireAdapter()
	if err != nil {
		return nil, errors.Join(err, cleanupErr)
	}
	fail := func(err error) (*Device, error) {
		closeAdapter(adapter)
		return nil, err
	}

	luid := winipcfg.LUID(adapter.LUID())
	if err := configureIPv4Interface(luid, mtu); err != nil {
		return fail(err)
	}
	addrPrefix := netip.PrefixFrom(tunAddr, prefix.Bits())
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{addrPrefix}); err != nil {
		return fail(fmt.Errorf("tun: set address %v: %w", addrPrefix, err))
	}
	if err := setDNSServer(GUID, dnsAddr); err != nil {
		return fail(err)
	}
	sess, err := adapter.StartSession(ringCapacity)
	if err != nil {
		return fail(fmt.Errorf("tun: start session: %w", err))
	}
	d, err := newDevice(sess, adapter, prefix, mtu, uint64(luid))
	if err != nil {
		sess.End()
		return fail(err)
	}
	return d, nil
}

// newDevice wraps a started session. It owns sess and adapter from now on.
func newDevice(sess ringSession, adapter adapterCloser, prefix netip.Prefix, mtu int, luid uint64) (*Device, error) {
	tunAddr, dnsAddr, err := hosts(prefix)
	if err != nil {
		return nil, err
	}
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("tun: create close event: %w", err)
	}
	return &Device{
		sess:       sess,
		adapter:    adapter,
		readWait:   sess.ReadWaitEvent(),
		closeEvent: ev,
		prefix:     prefix.Masked(),
		addr:       tunAddr,
		dnsAddr:    dnsAddr,
		luid:       luid,
		mtu:        mtu,
	}, nil
}

// configureIPv4Interface sets metric, MTU and disables router discovery on
// the adapter's IPv4 interface row.
func configureIPv4Interface(luid winipcfg.LUID, mtu int) error {
	var row *winipcfg.MibIPInterfaceRow
	var err error
	// The IPv4 row can appear a moment after the adapter.
	for i := 0; i < 20; i++ {
		row, err = luid.IPInterface(windows.AF_INET)
		if !errors.Is(err, windows.ERROR_NOT_FOUND) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("tun: get IPv4 interface: %w", err)
	}
	row.UseAutomaticMetric = false
	row.Metric = Metric
	row.NLMTU = uint32(mtu)
	row.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	row.DadTransmits = 0
	row.ManagedAddressConfigurationSupported = false
	row.OtherStatefulConfigurationSupported = false
	if err := row.Set(); err != nil {
		return fmt.Errorf("tun: set IPv4 interface: %w", err)
	}
	return nil
}

// setDNSServer makes addr the only DNS server of the adapter, without a
// search suffix (Windows 10 2004 and later).
func setDNSServer(guid windows.GUID, addr netip.Addr) error {
	ns, err := windows.UTF16PtrFromString(addr.String())
	if err != nil {
		return fmt.Errorf("tun: set DNS server: %w", err)
	}
	settings := &winipcfg.DnsInterfaceSettings{
		Version:    winipcfg.DnsInterfaceSettingsVersion1,
		Flags:      winipcfg.DnsInterfaceSettingsFlagNameserver,
		NameServer: ns,
	}
	if err := winipcfg.SetInterfaceDnsSettings(guid, settings); err != nil {
		return fmt.Errorf("tun: set DNS server %v: %w", addr, err)
	}
	return nil
}

// Addr returns the TUN address (first host of the prefix).
func (d *Device) Addr() netip.Addr { return d.addr }

// DNSAddr returns the TUN DNS server address (second host of the prefix).
func (d *Device) DNSAddr() netip.Addr { return d.dnsAddr }

// Prefix returns the TUN subnet.
func (d *Device) Prefix() netip.Prefix { return d.prefix }

// LUID returns the adapter's interface LUID.
func (d *Device) LUID() uint64 { return d.luid }

// MTU returns the adapter MTU.
func (d *Device) MTU() int { return d.mtu }

// ReadPacket blocks until a packet is available, copies it into buf and
// returns its length. A packet longer than buf is truncated, so buf should
// hold at least wintun.PacketSizeMax bytes. It returns os.ErrClosed after
// Close.
func (d *Device) ReadPacket(buf []byte) (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	waitOn := []windows.Handle{d.readWait, d.closeEvent}
	for {
		if d.closed || d.closing.Load() {
			return 0, os.ErrClosed
		}
		pkt, err := d.sess.ReceivePacket()
		switch {
		case err == nil:
			n := copy(buf, pkt)
			d.sess.ReleaseReceivePacket(pkt)
			return n, nil
		case errors.Is(err, windows.ERROR_NO_MORE_ITEMS):
			if _, err := windows.WaitForMultipleObjects(waitOn, false, windows.INFINITE); err != nil {
				return 0, fmt.Errorf("tun: wait for packets: %w", err)
			}
		case errors.Is(err, windows.ERROR_HANDLE_EOF):
			return 0, os.ErrClosed
		case errors.Is(err, windows.ERROR_INVALID_DATA):
			return 0, errors.New("tun: receive ring corrupt")
		default:
			return 0, fmt.Errorf("tun: receive packet: %w", err)
		}
	}
}

// WritePacket sends pkt towards the applications. The packet is dropped
// (without error) when the send ring is full.
func (d *Device) WritePacket(pkt []byte) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed || d.closing.Load() {
		return os.ErrClosed
	}
	if len(pkt) == 0 {
		return nil
	}
	out, err := d.sess.AllocateSendPacket(len(pkt))
	switch {
	case err == nil:
		copy(out, pkt)
		d.sess.SendPacket(out)
		return nil
	case errors.Is(err, windows.ERROR_BUFFER_OVERFLOW):
		return nil // ring full: drop like a congested link
	case errors.Is(err, windows.ERROR_HANDLE_EOF):
		return os.ErrClosed
	default:
		return fmt.Errorf("tun: send packet: %w", err)
	}
}

// AddCaptureRoutes adds 0.0.0.0/1 and 128.0.0.0/1 on the adapter, next hop
// 0.0.0.0, route metric 0, in the active store only (CreateIpForwardEntry2).
func (d *Device) AddCaptureRoutes() error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed || d.closing.Load() {
		return os.ErrClosed
	}
	luid := winipcfg.LUID(d.luid)
	for i, dst := range captureDsts {
		err := luid.AddRoute(dst, netip.IPv4Unspecified(), 0)
		if err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			deleteRoutes(luid, captureDsts[:i])
			return fmt.Errorf("tun: add capture route %v: %w", dst, err)
		}
	}
	return nil
}

// RemoveCaptureRoutes deletes the capture routes. After Close it does
// nothing: the routes vanished with the adapter.
func (d *Device) RemoveCaptureRoutes() error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.closed {
		return nil
	}
	return deleteRoutes(winipcfg.LUID(d.luid), captureDsts)
}

// Close ends the session and closes the adapter; Windows removes the
// adapter together with its routes. It is safe to call more than once and
// always returns nil.
func (d *Device) Close() error {
	d.once.Do(func() {
		d.closing.Store(true)
		windows.SetEvent(d.closeEvent)
		d.mu.Lock()
		defer d.mu.Unlock()
		d.closed = true
		d.sess.End()
		closeAdapter(d.adapter)
		windows.CloseHandle(d.closeEvent)
	})
	return nil
}

// closeAdapter closes a Wintun adapter. WintunCloseAdapter returns VOID, so
// the error wintun-go derives from the leftover RAX and GetLastError carries
// no information and is ignored.
func closeAdapter(a adapterCloser) {
	_ = a.Close()
}

// Cleanup removes leftovers of a crashed run (spec 7 step 2, spec 11): our
// multicast route metrics and the capture routes of an adapter with our
// GUID. It first claims the instance guard and changes nothing, returning
// ErrOtherInstance, while another fespeed process holds it: that process's
// adapter, capture routes and multicast routes are live, not leftovers. A
// leftover adapter needs no removal: Wintun 0.14 removes an adapter when the
// process that created it exits, and WintunOpenAdapter plus
// WintunCloseAdapter never removes one. It must not be called while a
// Device of this process is open.
func Cleanup() error {
	if err := ClaimInstance(); err != nil {
		return err
	}
	var errs []error
	if err := clearMulticastRoutes(); err != nil {
		errs = append(errs, err)
	}
	if err := deleteLeftoverRoutes(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// deleteLeftoverCaptureRoutes deletes the capture routes of an adapter with
// our GUID, if there is one. Under the instance guard such an adapter can only
// be one that Wintun is still removing after its process died.
func deleteLeftoverCaptureRoutes() error {
	guid := GUID
	luid, err := winipcfg.LUIDFromGUID(&guid)
	if err != nil {
		return nil
	}
	return deleteRoutes(luid, captureDsts)
}

// isNotFound reports whether err means "no such object".
func isNotFound(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
		errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}
