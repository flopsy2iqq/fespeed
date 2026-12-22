package wifi

import (
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// wlanapi.dll is not part of x/sys/windows; every buffer it returns is freed
// with WlanFreeMemory.
var (
	modwlanapi = windows.NewLazySystemDLL("wlanapi.dll")

	procWlanOpenHandle              = modwlanapi.NewProc("WlanOpenHandle")
	procWlanCloseHandle             = modwlanapi.NewProc("WlanCloseHandle")
	procWlanFreeMemory              = modwlanapi.NewProc("WlanFreeMemory")
	procWlanEnumInterfaces          = modwlanapi.NewProc("WlanEnumInterfaces")
	procWlanQueryInterface          = modwlanapi.NewProc("WlanQueryInterface")
	procWlanGetAvailableNetworkList = modwlanapi.NewProc("WlanGetAvailableNetworkList")
	procWlanScan                    = modwlanapi.NewProc("WlanScan")
	procWlanConnect                 = modwlanapi.NewProc("WlanConnect")
	procWlanRegisterNotification    = modwlanapi.NewProc("WlanRegisterNotification")
)

// loadWLAN resolves every procedure once, so a machine without wlanapi.dll
// gets ErrNoWLAN instead of a panic from LazyProc.Call.
var loadWLAN = sync.OnceValue(func() error {
	for _, p := range []*windows.LazyProc{
		procWlanOpenHandle, procWlanCloseHandle, procWlanFreeMemory, procWlanEnumInterfaces,
		procWlanQueryInterface, procWlanGetAvailableNetworkList, procWlanScan, procWlanConnect,
		procWlanRegisterNotification,
	} {
		if err := p.Find(); err != nil {
			return err
		}
	}
	return nil
})

// wlanapi.h constants.
const (
	wlanClientVersion2 = 2 // Windows Vista and later

	wlanIntfOpcodeCurrentConnection = 7 // wlan_intf_opcode_current_connection
	wlanInterfaceStateConnected     = 1 // wlan_interface_state_connected

	wlanAvailableNetworkIncludeAllManualHiddenProfiles = 0x00000002
	wlanAvailableNetworkConnected                      = 0x00000001 // WLAN_AVAILABLE_NETWORK.dwFlags
	wlanAvailableNetworkHasProfile                     = 0x00000002

	wlanConnectionModeProfile  = 0 // wlan_connection_mode_profile
	dot11BSSTypeInfrastructure = 1 // dot11_BSS_type_infrastructure

	wlanNotificationSourceACM       = 0x00000008
	wlanNotificationACMScanComplete = 7 // wlan_notification_acm_scan_complete
	wlanNotificationACMScanFail     = 8 // wlan_notification_acm_scan_fail
)

// scanWaitTimeout bounds the wait for a scan to finish; drivers must complete
// a scan within 4 seconds.
const scanWaitTimeout = 4 * time.Second

// DOT11_SSID
type dot11SSID struct {
	Length uint32
	SSID   [32]byte
}

// WLAN_ASSOCIATION_ATTRIBUTES
type wlanAssociationAttributes struct {
	SSID          dot11SSID
	BSSType       uint32
	BSSID         [6]byte
	PhyType       uint32
	PhyIndex      uint32
	SignalQuality uint32 // 0-100
	RxRate        uint32
	TxRate        uint32
}

// WLAN_SECURITY_ATTRIBUTES
type wlanSecurityAttributes struct {
	SecurityEnabled int32
	OneXEnabled     int32
	AuthAlgorithm   uint32
	CipherAlgorithm uint32
}

// WLAN_CONNECTION_ATTRIBUTES
type wlanConnectionAttributes struct {
	State       uint32
	Mode        uint32
	ProfileName [256]uint16
	Association wlanAssociationAttributes
	Security    wlanSecurityAttributes
}

// WLAN_AVAILABLE_NETWORK
type wlanAvailableNetwork struct {
	ProfileName            [256]uint16
	SSID                   dot11SSID
	BSSType                uint32
	NumberOfBSSIDs         uint32
	NetworkConnectable     int32
	NotConnectableReason   uint32
	NumberOfPhyTypes       uint32
	PhyTypes               [8]uint32
	MorePhyTypes           int32
	SignalQuality          uint32 // 0-100
	SecurityEnabled        int32
	DefaultAuthAlgorithm   uint32
	DefaultCipherAlgorithm uint32
	Flags                  uint32
	Reserved               uint32
}

// WLAN_AVAILABLE_NETWORK_LIST
type wlanAvailableNetworkList struct {
	NumberOfItems uint32
	Index         uint32
	Network       [1]wlanAvailableNetwork
}

// WLAN_INTERFACE_INFO
type wlanInterfaceInfo struct {
	InterfaceGUID windows.GUID
	Description   [256]uint16
	State         uint32
}

// WLAN_INTERFACE_INFO_LIST
type wlanInterfaceInfoList struct {
	NumberOfItems uint32
	Index         uint32
	InterfaceInfo [1]wlanInterfaceInfo
}

// WLAN_CONNECTION_PARAMETERS
type wlanConnectionParameters struct {
	Mode      uint32
	Profile   *uint16
	SSID      *dot11SSID
	BSSIDList unsafe.Pointer // PDOT11_BSSID_LIST, always nil
	BSSType   uint32
	Flags     uint32
}

// WLAN_NOTIFICATION_DATA (L2_NOTIFICATION_DATA)
type wlanNotificationData struct {
	Source        uint32
	Code          uint32
	InterfaceGUID windows.GUID
	DataSize      uint32
	Data          uintptr
}

// wlanError maps a wlanapi return code to an error; a stopped or missing
// WLAN service becomes ErrNoWLAN.
func wlanError(op string, code uintptr) error {
	errno := syscall.Errno(code)
	switch errno {
	case windows.ERROR_SERVICE_NOT_ACTIVE, windows.ERROR_SERVICE_DOES_NOT_EXIST:
		return ErrNoWLAN
	}
	return fmt.Errorf("wifi: %s: %w", op, errno)
}

// parseGUID converts a link ID to the interface GUID that wlanapi expects
// (the WLAN interface GUID is the adapter's interface GUID).
func parseGUID(id model.LinkID) (windows.GUID, error) {
	n := model.NormalizeLinkID(string(id))
	if n == "" {
		return windows.GUID{}, fmt.Errorf("wifi: bad interface id %q", id)
	}
	g, err := windows.GUIDFromString(string(n))
	if err != nil {
		return windows.GUID{}, fmt.Errorf("wifi: bad interface id %q: %w", id, err)
	}
	return g, nil
}

// client is one wlanapi client handle; each exported call opens its own, so
// the functions are safe for concurrent use.
type client struct{ h windows.Handle }

func openClient() (*client, error) {
	if err := loadWLAN(); err != nil {
		return nil, ErrNoWLAN
	}
	var negotiated uint32
	var h windows.Handle
	r, _, _ := procWlanOpenHandle.Call(wlanClientVersion2, 0,
		uintptr(unsafe.Pointer(&negotiated)), uintptr(unsafe.Pointer(&h)))
	if r != 0 {
		return nil, wlanError("WlanOpenHandle", r)
	}
	return &client{h: h}, nil
}

// close also unregisters any notification registered on the handle.
func (c *client) close() {
	procWlanCloseHandle.Call(uintptr(c.h), 0)
}

func freeMemory(p unsafe.Pointer) {
	if p != nil {
		procWlanFreeMemory.Call(uintptr(p))
	}
}

// Current returns the connected SSID and signal quality (0-100) of the
// adapter via WlanQueryInterface(wlan_intf_opcode_current_connection).
// connected is false when the adapter is not associated.
func Current(id model.LinkID) (ssid string, signalPct int, connected bool, err error) {
	g, err := parseGUID(id)
	if err != nil {
		return "", 0, false, err
	}
	c, err := openClient()
	if err != nil {
		return "", 0, false, err
	}
	defer c.close()

	var size, valueType uint32
	var data unsafe.Pointer
	r, _, _ := procWlanQueryInterface.Call(uintptr(c.h), uintptr(unsafe.Pointer(&g)),
		wlanIntfOpcodeCurrentConnection, 0, uintptr(unsafe.Pointer(&size)),
		uintptr(unsafe.Pointer(&data)), uintptr(unsafe.Pointer(&valueType)))
	if syscall.Errno(r) == windows.ERROR_INVALID_STATE {
		return "", 0, false, nil // not connected
	}
	if r != 0 {
		return "", 0, false, wlanError("WlanQueryInterface", r)
	}
	defer freeMemory(data)
	if data == nil || uintptr(size) < unsafe.Sizeof(wlanConnectionAttributes{}) {
		return "", 0, false, fmt.Errorf("wifi: WlanQueryInterface: short reply (%d bytes)", size)
	}
	a := (*wlanConnectionAttributes)(data)
	if a.State != wlanInterfaceStateConnected {
		return "", 0, false, nil
	}
	assoc := &a.Association
	return ssidString(assoc.SSID.Length, assoc.SSID.SSID), clampPct(int(assoc.SignalQuality)), true, nil
}

// scans tracks the age of each interface's network list.
var scans scanTracker

// Networks lists the visible networks of the adapter
// (WlanGetAvailableNetworkList with
// WLAN_AVAILABLE_NETWORK_INCLUDE_ALL_MANUAL_HIDDEN_PROFILES), merged by SSID
// keeping the best signal. When the list is older than 10 s it first scans and
// waits up to 4 s for the scan to finish (best effort: scan errors are
// ignored).
func Networks(id model.LinkID) ([]model.WifiNetwork, error) {
	g, err := parseGUID(id)
	if err != nil {
		return nil, err
	}
	c, err := openClient()
	if err != nil {
		return nil, err
	}
	defer c.close()

	if scans.stale(g.String(), time.Now()) {
		_ = c.scanAndWait(&g, scanWaitTimeout)
	}

	var list *wlanAvailableNetworkList
	r, _, _ := procWlanGetAvailableNetworkList.Call(uintptr(c.h), uintptr(unsafe.Pointer(&g)),
		wlanAvailableNetworkIncludeAllManualHiddenProfiles, 0, uintptr(unsafe.Pointer(&list)))
	if r != 0 {
		return nil, wlanError("WlanGetAvailableNetworkList", r)
	}
	defer freeMemory(unsafe.Pointer(list))
	if list == nil || list.NumberOfItems == 0 {
		return []model.WifiNetwork{}, nil
	}
	items := unsafe.Slice(&list.Network[0], list.NumberOfItems)
	raw := make([]model.WifiNetwork, 0, len(items))
	for i := range items {
		n := &items[i]
		raw = append(raw, model.WifiNetwork{
			SSID:        ssidString(n.SSID.Length, n.SSID.SSID),
			SignalPct:   int(n.SignalQuality),
			Secure:      n.SecurityEnabled != 0,
			HasProfile:  n.Flags&wlanAvailableNetworkHasProfile != 0,
			ProfileName: windows.UTF16ToString(n.ProfileName[:]),
			Connected:   n.Flags&wlanAvailableNetworkConnected != 0,
		})
	}
	return mergeNetworks(raw), nil
}

// Scan asks the adapter to scan for networks (WlanScan). It returns when the
// request is accepted; the scan itself finishes within about 4 seconds.
func Scan(id model.LinkID) error {
	g, err := parseGUID(id)
	if err != nil {
		return err
	}
	c, err := openClient()
	if err != nil {
		return err
	}
	defer c.close()
	return c.scan(&g)
}

// scan requests a scan. Only an accepted request refreshes the list age, so a
// refused scan is retried by the next Networks call.
func (c *client) scan(g *windows.GUID) error {
	r, _, _ := procWlanScan.Call(uintptr(c.h), uintptr(unsafe.Pointer(g)), 0, 0, 0)
	if r != 0 {
		return wlanError("WlanScan", r)
	}
	scans.mark(g.String(), time.Now())
	return nil
}

// scanAndWait scans and waits for the scan_complete or scan_fail notification
// of the interface, at most timeout. Without notifications it only scans.
func (c *client) scanAndWait(g *windows.GUID, timeout time.Duration) error {
	ch, remove := addScanWaiter(*g)
	defer remove()
	var prev uint32
	r, _, _ := procWlanRegisterNotification.Call(uintptr(c.h), wlanNotificationSourceACM, 1,
		notifyCallback(), 0, 0, uintptr(unsafe.Pointer(&prev)))
	if err := c.scan(g); err != nil {
		return err
	}
	if r != 0 {
		return nil // no notifications: do not wait blindly
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-ch:
	case <-t.C:
	}
	return nil
}

// scanWaiters maps an interface GUID to the channels waiting for its scan.
var scanWaiters struct {
	mu sync.Mutex
	m  map[windows.GUID]map[chan struct{}]struct{}
}

func addScanWaiter(g windows.GUID) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	scanWaiters.mu.Lock()
	if scanWaiters.m == nil {
		scanWaiters.m = make(map[windows.GUID]map[chan struct{}]struct{})
	}
	set := scanWaiters.m[g]
	if set == nil {
		set = make(map[chan struct{}]struct{})
		scanWaiters.m[g] = set
	}
	set[ch] = struct{}{}
	scanWaiters.mu.Unlock()
	remove := func() {
		scanWaiters.mu.Lock()
		defer scanWaiters.mu.Unlock()
		if set := scanWaiters.m[g]; set != nil {
			delete(set, ch)
			if len(set) == 0 {
				delete(scanWaiters.m, g)
			}
		}
	}
	return ch, remove
}

// wlanNotify is the WLAN_NOTIFICATION_CALLBACK. It runs on a wlanapi thread
// and must not block.
func wlanNotify(d *wlanNotificationData, _ uintptr) uintptr {
	if d == nil || d.Source != wlanNotificationSourceACM {
		return 0
	}
	if d.Code != wlanNotificationACMScanComplete && d.Code != wlanNotificationACMScanFail {
		return 0
	}
	scanWaiters.mu.Lock()
	defer scanWaiters.mu.Unlock()
	for ch := range scanWaiters.m[d.InterfaceGUID] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return 0
}

// notifyCallback is created once: Windows callbacks are a limited resource.
var notifyCallback = sync.OnceValue(func() uintptr { return windows.NewCallback(wlanNotify) })

// Connect connects the adapter to the network of an existing Windows profile
// (wlan_connection_mode_profile). It returns once Windows accepted the request;
// the result shows up as an adapter change.
func Connect(id model.LinkID, profile string) error {
	if profile == "" {
		return errors.New("wifi: connect: empty profile name")
	}
	g, err := parseGUID(id)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(profile)
	if err != nil {
		return fmt.Errorf("wifi: connect: bad profile name: %w", err)
	}
	c, err := openClient()
	if err != nil {
		return err
	}
	defer c.close()
	params := wlanConnectionParameters{
		Mode:    wlanConnectionModeProfile,
		Profile: p,
		BSSType: dot11BSSTypeInfrastructure,
	}
	r, _, _ := procWlanConnect.Call(uintptr(c.h), uintptr(unsafe.Pointer(&g)),
		uintptr(unsafe.Pointer(&params)), 0)
	if r != 0 {
		return wlanError("WlanConnect", r)
	}
	return nil
}

// interfaceGUIDs lists the WLAN interfaces (WlanEnumInterfaces).
func interfaceGUIDs() ([]windows.GUID, error) {
	c, err := openClient()
	if err != nil {
		return nil, err
	}
	defer c.close()
	var list *wlanInterfaceInfoList
	r, _, _ := procWlanEnumInterfaces.Call(uintptr(c.h), 0, uintptr(unsafe.Pointer(&list)))
	if r != 0 {
		return nil, wlanError("WlanEnumInterfaces", r)
	}
	defer freeMemory(unsafe.Pointer(list))
	if list == nil || list.NumberOfItems == 0 {
		return nil, nil
	}
	items := unsafe.Slice(&list.InterfaceInfo[0], list.NumberOfItems)
	out := make([]windows.GUID, 0, len(items))
	for i := range items {
		out = append(out, items[i].InterfaceGUID)
	}
	return out, nil
}
