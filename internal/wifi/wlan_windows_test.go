//go:build windows

package wifi

import (
	"errors"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// The wlanapi structures are read straight from memory, so their Go layout
// must match the C layout (wlanapi.h, 64-bit).
func TestStructLayout(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("layout constants are for 64-bit Windows")
	}
	var l wlanAvailableNetworkList
	var il wlanInterfaceInfoList
	var ca wlanConnectionAttributes
	var aa wlanAssociationAttributes
	var an wlanAvailableNetwork
	var cp wlanConnectionParameters
	var nd wlanNotificationData
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"DOT11_SSID", unsafe.Sizeof(dot11SSID{}), 36},
		{"WLAN_ASSOCIATION_ATTRIBUTES", unsafe.Sizeof(wlanAssociationAttributes{}), 68},
		{"WLAN_CONNECTION_ATTRIBUTES", unsafe.Sizeof(wlanConnectionAttributes{}), 604},
		{"WLAN_CONNECTION_ATTRIBUTES.wlanAssociationAttributes", unsafe.Offsetof(ca.Association), 520},
		{"WLAN_AVAILABLE_NETWORK", unsafe.Sizeof(wlanAvailableNetwork{}), 628},
		{"WLAN_AVAILABLE_NETWORK_LIST.Network", unsafe.Offsetof(l.Network), 8},
		{"WLAN_INTERFACE_INFO", unsafe.Sizeof(wlanInterfaceInfo{}), 532},
		{"WLAN_INTERFACE_INFO_LIST.InterfaceInfo", unsafe.Offsetof(il.InterfaceInfo), 8},
		{"WLAN_CONNECTION_PARAMETERS", unsafe.Sizeof(wlanConnectionParameters{}), 40},
		{"WLAN_NOTIFICATION_DATA", unsafe.Sizeof(wlanNotificationData{}), 40},
		// Offsets of the fields the code reads or writes.
		{"WLAN_CONNECTION_ATTRIBUTES.strProfileName", unsafe.Offsetof(ca.ProfileName), 8},
		{"WLAN_ASSOCIATION_ATTRIBUTES.dot11PhyType", unsafe.Offsetof(aa.PhyType), 48},
		{"WLAN_ASSOCIATION_ATTRIBUTES.wlanSignalQuality", unsafe.Offsetof(aa.SignalQuality), 56},
		{"WLAN_AVAILABLE_NETWORK.dot11Ssid", unsafe.Offsetof(an.SSID), 512},
		{"WLAN_AVAILABLE_NETWORK.dot11PhyTypes", unsafe.Offsetof(an.PhyTypes), 568},
		{"WLAN_AVAILABLE_NETWORK.wlanSignalQuality", unsafe.Offsetof(an.SignalQuality), 604},
		{"WLAN_AVAILABLE_NETWORK.bSecurityEnabled", unsafe.Offsetof(an.SecurityEnabled), 608},
		{"WLAN_AVAILABLE_NETWORK.dwFlags", unsafe.Offsetof(an.Flags), 620},
		{"WLAN_CONNECTION_PARAMETERS.strProfile", unsafe.Offsetof(cp.Profile), 8},
		{"WLAN_CONNECTION_PARAMETERS.dot11BssType", unsafe.Offsetof(cp.BSSType), 32},
		{"WLAN_NOTIFICATION_DATA.InterfaceGuid", unsafe.Offsetof(nd.InterfaceGUID), 8},
		{"WLAN_NOTIFICATION_DATA.pData", unsafe.Offsetof(nd.Data), 32},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s: %d, want %d", tt.name, tt.got, tt.want)
		}
	}
}

func TestWlanError(t *testing.T) {
	if err := wlanError("WlanOpenHandle", uintptr(windows.ERROR_SERVICE_NOT_ACTIVE)); !errors.Is(err, ErrNoWLAN) {
		t.Errorf("1062: got %v, want ErrNoWLAN", err)
	}
	if err := wlanError("WlanOpenHandle", uintptr(windows.ERROR_SERVICE_DOES_NOT_EXIST)); !errors.Is(err, ErrNoWLAN) {
		t.Errorf("1060: got %v, want ErrNoWLAN", err)
	}
	err := wlanError("WlanScan", uintptr(windows.ERROR_ACCESS_DENIED))
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, ErrNoWLAN) {
		t.Errorf("access denied: got %v", err)
	}
	if err == nil || err.Error()[:6] != "wifi: " {
		t.Errorf("error %q must start with the package prefix", err)
	}
}

func TestParseGUID(t *testing.T) {
	g, err := parseGUID("{1A2B3C4D-1111-4A01-8B01-0123456789A1}")
	if err != nil {
		t.Fatalf("parseGUID: %v", err)
	}
	if g.String() != "{1A2B3C4D-1111-4A01-8B01-0123456789A1}" {
		t.Fatalf("parseGUID = %s", g)
	}
	if _, err := parseGUID("1a2b3c4d-1111-4a01-8b01-0123456789a1"); err != nil {
		t.Fatalf("parseGUID without braces: %v", err)
	}
	if _, err := parseGUID("not-a-guid"); err == nil {
		t.Fatal("parseGUID accepted garbage")
	}
}

func TestScanNotificationDispatch(t *testing.T) {
	g1, _ := parseGUID("{1A2B3C4D-1111-4A01-8B01-0123456789A1}")
	g2, _ := parseGUID("{0A2B3C4D-2222-4A02-8B02-0123456789A2}")
	ch, remove := addScanWaiter(g1)
	defer remove()

	// Another interface and an unrelated code must not wake the waiter.
	wlanNotify(&wlanNotificationData{Source: wlanNotificationSourceACM, Code: wlanNotificationACMScanComplete, InterfaceGUID: g2}, 0)
	wlanNotify(&wlanNotificationData{Source: wlanNotificationSourceACM, Code: 9, InterfaceGUID: g1}, 0)
	wlanNotify(&wlanNotificationData{Source: 0x10, Code: wlanNotificationACMScanComplete, InterfaceGUID: g1}, 0)
	wlanNotify(nil, 0)
	select {
	case <-ch:
		t.Fatal("waiter woken by an unrelated notification")
	case <-time.After(20 * time.Millisecond):
	}

	wlanNotify(&wlanNotificationData{Source: wlanNotificationSourceACM, Code: wlanNotificationACMScanFail, InterfaceGUID: g1}, 0)
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("scan_fail did not wake the waiter")
	}

	ch2, remove2 := addScanWaiter(g1)
	remove2()
	// After remove, notifications must not block or panic.
	wlanNotify(&wlanNotificationData{Source: wlanNotificationSourceACM, Code: wlanNotificationACMScanComplete, InterfaceGUID: g1}, 0)
	select {
	case <-ch2:
		t.Fatal("removed waiter was woken")
	default:
	}
}

func TestBadLinkID(t *testing.T) {
	if _, _, _, err := Current("garbage"); err == nil {
		t.Error("Current accepted a bad link ID")
	}
	if _, err := Networks("garbage"); err == nil {
		t.Error("Networks accepted a bad link ID")
	}
	if err := Scan("garbage"); err == nil {
		t.Error("Scan accepted a bad link ID")
	}
	if err := Connect("garbage", "profile"); err == nil {
		t.Error("Connect accepted a bad link ID")
	}
	if err := Connect("{1A2B3C4D-1111-4A01-8B01-0123456789A1}", ""); err == nil {
		t.Error("Connect accepted an empty profile")
	}
}

// A scan that Windows refused did not refresh the network list, so the next
// Networks call must try again instead of trusting the list for 10 s.
func TestFailedScanKeepsListStale(t *testing.T) {
	const id = "{00000000-0000-0000-0000-000000000002}" // not a WLAN interface
	g, err := parseGUID(id)
	if err != nil {
		t.Fatal(err)
	}
	err = Scan(id)
	if errors.Is(err, ErrNoWLAN) {
		t.Skip("WLAN service not available")
	}
	if err == nil {
		t.Skip("WlanScan accepted a made-up interface GUID")
	}
	if !scans.stale(g.String(), time.Now()) {
		t.Errorf("failed scan (%v) marked the network list fresh", err)
	}
}

// TestSmoke reads the WLAN state of the machine. It never connects.
func TestSmoke(t *testing.T) {
	ifaces, err := interfaceGUIDs()
	if errors.Is(err, ErrNoWLAN) {
		t.Skip("WLAN service not available")
	}
	if err != nil {
		t.Fatalf("interfaceGUIDs: %v", err)
	}
	if len(ifaces) == 0 {
		// A GUID that is not a WLAN interface must give an error or "not connected".
		_, _, connected, err := Current("{00000000-0000-0000-0000-000000000001}")
		if err == nil && connected {
			t.Error("unknown interface reported as connected")
		}
		t.Logf("no WLAN interfaces; Current on a foreign GUID: err=%v", err)
		// Networks registers the scan notification callback and must not hang.
		start := time.Now()
		nets, err := Networks("{00000000-0000-0000-0000-000000000001}")
		if err == nil && len(nets) != 0 {
			t.Errorf("unknown interface has networks: %+v", nets)
		}
		if el := time.Since(start); el > scanWaitTimeout+2*time.Second {
			t.Errorf("Networks took %v", el)
		}
		t.Logf("Networks on a foreign GUID: err=%v", err)
		return
	}
	for _, g := range ifaces {
		id := model.LinkID(g.String())
		ssid, sig, connected, err := Current(id)
		if err != nil {
			t.Errorf("Current(%s): %v", id, err)
			continue
		}
		if sig < 0 || sig > 100 || (!connected && ssid != "") {
			t.Errorf("Current(%s) = %q, %d, %v", id, ssid, sig, connected)
		}
		nets, err := Networks(id)
		if err != nil {
			t.Errorf("Networks(%s): %v", id, err)
			continue
		}
		for _, n := range nets {
			if n.SSID == "" || n.SignalPct < 0 || n.SignalPct > 100 {
				t.Errorf("bad network %+v", n)
			}
		}
		t.Logf("%s: ssid=%q signal=%d connected=%v networks=%d", id, ssid, sig, connected, len(nets))
	}
}
