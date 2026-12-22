// Package links enumerates the network adapters that can serve as sources,
// decides which of them the GUI offers as candidates, maps configured sources
// to the adapters present right now and watches Windows for changes (spec 6.12).
package links

import (
	"strings"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// IANA interface types used by the rules below.
const (
	ifTypeEthernet    = 6
	ifTypeLoopback    = 24
	ifTypePropVirtual = 53
	ifTypeIEEE80211   = 71
	ifTypeTunnel      = 131
	ifTypeWWANPP      = 243
	ifTypeWWANPP2     = 244
)

// ownAlias is the interface alias of fespeed's own Wintun adapter.
const ownAlias = model.TunAdapterName

// mobileMarkers are lower-case substrings of the description or component ID
// that identify a phone or modem sharing its mobile connection.
var mobileMarkers = []string{
	"rndis",
	"ncm",
	"pdanet",
	"pnet",
	"remote ndis",
	"mobile broadband",
	// Additions beyond the plan list: RNDIS by its USB class triple (the
	// component ID of Android tethering), iPhone USB tethering, and Bluetooth
	// PAN, which reports IfType 6 but is a phone sharing its connection.
	`class_ef&subclass_04&prot_01`,
	`class_e0&subclass_01&prot_03`,
	"apple mobile device ethernet",
	"ms_bthpan",
	"personal area network",
}

// overlayComponents are the component IDs (last path segment, lower case) of
// known overlay and VPN adapters.
var overlayComponents = []string{"rvnetmp60", "zttap300", "tap0901", "wintun", "ovpn-dco", "vms_mp"}

// overlayDescriptions are lower-case description substrings of known overlay
// and VPN adapters.
var overlayDescriptions = []string{
	"radmin",
	"zerotier",
	"tap-windows",
	"wintun",
	"openvpn",
	"wireguard",
	"speedify",
	"hyper-v virtual ethernet",
}

// KindOf classifies an adapter for its icon and label: IfType 71 is Wi-Fi;
// IfType 243/244 or a phone-tethering description or component ID is mobile;
// IfType 6 is Ethernet; anything else is other.
func KindOf(ifType uint32, description, componentID string) model.LinkKind {
	if ifType == ifTypeIEEE80211 {
		return model.KindWiFi
	}
	if ifType == ifTypeWWANPP || ifType == ifTypeWWANPP2 {
		return model.KindMobile
	}
	desc := strings.ToLower(description)
	comp := strings.ToLower(componentID)
	for _, m := range mobileMarkers {
		if strings.Contains(desc, m) || strings.Contains(comp, m) {
			return model.KindMobile
		}
	}
	if ifType == ifTypeEthernet {
		return model.KindEthernet
	}
	return model.KindOther
}

// IsOverlay reports whether the adapter is fespeed's own adapter or a known
// overlay/VPN adapter (Radmin, ZeroTier, TAP, Wintun, OpenVPN, WireGuard,
// Speedify, Hyper-V). Such adapters are hidden in the Sources panel unless the
// user asks to see all of them.
func IsOverlay(alias, description, componentID string) bool {
	if strings.EqualFold(alias, ownAlias) {
		return true
	}
	comp := strings.ToLower(componentID)
	if i := strings.LastIndexByte(comp, '\\'); i >= 0 {
		comp = comp[i+1:]
	}
	for _, c := range overlayComponents {
		if comp == c {
			return true
		}
	}
	desc := strings.ToLower(description)
	for _, d := range overlayDescriptions {
		if strings.Contains(desc, d) {
			return true
		}
	}
	return false
}
