// Package model holds the types shared by every fespeed package. It has no
// dependencies besides the standard library, so any package may import it.
//
// Units: every *Bps field is bits per second. Durations in JSON DTOs are
// milliseconds in fields whose names end in "Ms".
package model

import (
	"net/netip"
	"time"
)

// LinkID identifies a source (network adapter) by its interface GUID in
// registry form, for example "{1A2B3C4D-0E5A-4F1C-9D0B-5B1A2C3D4E5F}".
// Comparisons are case-insensitive; use NormalizeLinkID before storing.
type LinkID string

// LinkKind is the kind of adapter, used for icons and labels.
type LinkKind string

const (
	KindEthernet LinkKind = "ethernet"
	KindWiFi     LinkKind = "wifi"
	KindMobile   LinkKind = "mobile"
	KindOther    LinkKind = "other"
)

// LinkState is the health state of a source (spec 6.7).
type LinkState int

const (
	StateProbing LinkState = iota
	StateUp
	StateLimited
	StateDown
)

func (s LinkState) String() string {
	switch s {
	case StateProbing:
		return "probing"
	case StateUp:
		return "up"
	case StateLimited:
		return "limited"
	case StateDown:
		return "down"
	}
	return "unknown"
}

// Mode is the balancing mode button in the GUI (spec 6.5).
type Mode string

const (
	ModeStable Mode = "stable"
	ModeMax    Mode = "max"
)

// Valid reports whether m is a known mode.
func (m Mode) Valid() bool { return m == ModeStable || m == ModeMax }

// FlowClass is the class of a flow (spec 6.1).
type FlowClass int

const (
	ClassBulk FlowClass = iota
	ClassSensitive
	ClassP2P
	ClassLocal
	ClassDNS
)

func (c FlowClass) String() string {
	switch c {
	case ClassBulk:
		return "bulk"
	case ClassSensitive:
		return "sensitive"
	case ClassP2P:
		return "p2p"
	case ClassLocal:
		return "local"
	case ClassDNS:
		return "dns"
	}
	return "unknown"
}

// IsBulkLike reports whether flows of this class are placed by the bulk rule.
func (c FlowClass) IsBulkLike() bool { return c == ClassBulk || c == ClassP2P }

// Proto is an IP protocol number.
type Proto uint8

const (
	ProtoTCP Proto = 6
	ProtoUDP Proto = 17
)

func (p Proto) String() string {
	switch p {
	case ProtoTCP:
		return "tcp"
	case ProtoUDP:
		return "udp"
	}
	return "ip"
}

// RoundOutcome is the result of one probe round (spec 6.7).
type RoundOutcome int

const (
	RoundNone RoundOutcome = iota
	RoundRUOnly
	RoundForeignOnly
	RoundBoth
)

// ForeignOK reports whether a foreign target answered (a "successful round").
func (o RoundOutcome) ForeignOK() bool { return o == RoundForeignOnly || o == RoundBoth }

// RUOK reports whether a Russian target answered.
func (o RoundOutcome) RUOK() bool { return o == RoundRUOnly || o == RoundBoth }

// OutcomeOf builds a RoundOutcome from the two reachability bits.
func OutcomeOf(ruOK, foreignOK bool) RoundOutcome {
	switch {
	case ruOK && foreignOK:
		return RoundBoth
	case foreignOK:
		return RoundForeignOnly
	case ruOK:
		return RoundRUOnly
	}
	return RoundNone
}

// Fingerprint identifies an adapter when its GUID changes (spec 6.12).
type Fingerprint struct {
	ComponentID string `json:"componentId,omitempty"`
	Description string `json:"description,omitempty"`
	USBVidPid   string `json:"usbVidPid,omitempty"`
}

// SourceConfig is one entry of config.json "sources".
type SourceConfig struct {
	GUID        LinkID      `json:"guid"`
	Enabled     bool        `json:"enabled"`
	Primary     bool        `json:"primary"`
	Fingerprint Fingerprint `json:"fingerprint"`
}

// LinkInfo is the current OS view of one adapter.
type LinkInfo struct {
	ID              LinkID       `json:"id"`
	Alias           string       `json:"alias"`
	Description     string       `json:"description"`
	LUID            uint64       `json:"luid"`
	IfIndex         uint32       `json:"ifIndex"`
	IfType          uint32       `json:"ifType"`
	Kind            LinkKind     `json:"kind"`
	OperUp          bool         `json:"operUp"`
	IPv4            netip.Addr   `json:"ipv4"`
	PrefixLen       int          `json:"prefixLen"`
	Gateway         netip.Addr   `json:"gateway"`
	DNS             []netip.Addr `json:"dns"`
	DNSSuffix       string       `json:"dnsSuffix,omitempty"`
	HasDefaultRoute bool         `json:"hasDefaultRoute"`
	HasGlobalIPv6   bool         `json:"hasGlobalIPv6"`
	Forwarding      bool         `json:"forwarding"`
	WeakHostSend    bool         `json:"weakHostSend"`
	Metric          uint32       `json:"metric"`
	SSID            string       `json:"ssid,omitempty"`
	SignalPct       int          `json:"signalPct,omitempty"`
	Hidden          bool         `json:"hidden"` // known overlay (Radmin, ZeroTier, ...)
	Fingerprint     Fingerprint  `json:"fingerprint"`
}

// Usable reports whether the adapter can carry traffic right now: up, with a
// non-APIPA IPv4 address and a default route on it.
func (l LinkInfo) Usable() bool {
	if !l.OperUp || !l.IPv4.IsValid() || !l.HasDefaultRoute {
		return false
	}
	return !IsAPIPA(l.IPv4)
}

// IsAPIPA reports whether a is in 169.254.0.0/16.
func IsAPIPA(a netip.Addr) bool {
	return a.Is4() && a.As4()[0] == 169 && a.As4()[1] == 254
}

// PauseReason explains why interception is wanted but not active (spec 7).
type PauseReason string

const (
	PauseNone       PauseReason = ""
	PauseOff        PauseReason = "off"
	PauseForwarding PauseReason = "forwarding"
	PauseLoop       PauseReason = "loop"
	PauseOtherVPN   PauseReason = "other-vpn"
	PauseAllDown    PauseReason = "all-down"
	PauseCrashLoop  PauseReason = "crash-loop"
	PauseNoSources  PauseReason = "no-sources"
	PauseStarting   PauseReason = "starting"
	PauseError      PauseReason = "error"
	// PauseDriver: Windows cannot install the Wintun driver. Nothing is
	// retried until the user asks for it (spec 7).
	PauseDriver PauseReason = "driver-broken"
)

// PowerState is reported in status and every stats event.
type PowerState struct {
	Wanted bool        `json:"wanted"`
	Active bool        `json:"active"`
	Reason PauseReason `json:"reason"`
	Detail string      `json:"detail,omitempty"`
}

// Warning codes shown in the GUI (spec 8).
const (
	WarnSpeedify       = "speedify"
	WarnHotspot        = "hotspot"
	WarnEqualMetrics   = "equal-metrics"
	WarnWifiMinimize   = "wifi-minimize"
	WarnDNSUnprotected = "dns-unprotected"
	WarnOtherVPN       = "other-vpn"
	WarnSourceMissing  = "source-missing"
	WarnLoop           = "loop"
	WarnCrashLoop      = "crash-loop"
	WarnDriver         = "driver-broken"
)

// Warning is one item of the warning list.
type Warning struct {
	Code string `json:"code"`
	Text string `json:"text"`
	Link LinkID `json:"link,omitempty"`
}

// LinkStats is the per-source part of a Snapshot.
type LinkStats struct {
	ID          LinkID    `json:"id"`
	Alias       string    `json:"alias"`
	Description string    `json:"description"`
	Kind        LinkKind  `json:"kind"`
	SSID        string    `json:"ssid,omitempty"`
	SignalPct   int       `json:"signalPct,omitempty"`
	IPv4        string    `json:"ipv4"`
	Gateway     string    `json:"gateway"`
	Present     bool      `json:"present"` // adapter found in the OS
	Enabled     bool      `json:"enabled"`
	Primary     bool      `json:"primary"`
	State       LinkState `json:"state"`
	StateName   string    `json:"stateName"`
	Suspect     bool      `json:"suspect"`
	RxBps       float64   `json:"rxBps"`
	TxBps       float64   `json:"txBps"`
	SRTTMs      float64   `json:"srttMs"`
	JitterMs    float64   `json:"jitterMs"`
	LossPct     float64   `json:"lossPct"`
	Flaps1h     int       `json:"flaps1h"` // times the source went Down in the last hour
	CapRxBps    float64   `json:"capRxBps"`
	CapTxBps    float64   `json:"capTxBps"`
	Flows       int       `json:"flows"`
	IPv6Blocked bool      `json:"ipv6Blocked"`
}

// Snapshot is the 1 Hz "stats" event payload.
type Snapshot struct {
	Time           time.Time   `json:"time"`
	Power          PowerState  `json:"power"`
	Mode           Mode        `json:"mode"`
	Links          []LinkStats `json:"links"`
	SensitiveLink  LinkID      `json:"sensitiveLink"`
	SensitivePin   LinkID      `json:"sensitivePin"`   // source chosen by the user for games and calls; "" = automatic
	SensitiveOther int         `json:"sensitiveOther"` // sensitive flows still on another link
	FlowsSensitive int         `json:"flowsSensitive"`
	FlowsBulk      int         `json:"flowsBulk"`
	TotalRxBps     float64     `json:"totalRxBps"`
	TotalTxBps     float64     `json:"totalTxBps"`
	Warnings       []Warning   `json:"warnings"`
}

// FlowInfo is one row of the flow list.
type FlowInfo struct {
	ID        uint64  `json:"id"`
	Proto     string  `json:"proto"`
	Src       string  `json:"src"`
	Dst       string  `json:"dst"`
	Host      string  `json:"host,omitempty"`
	Process   string  `json:"process,omitempty"`
	Class     string  `json:"class"`
	Link      LinkID  `json:"link"`
	RxBytes   uint64  `json:"rxBytes"`
	TxBytes   uint64  `json:"txBytes"`
	RxBps     float64 `json:"rxBps"`
	StartedMs int64   `json:"startedMs"` // unix milliseconds
}

// Candidate is one adapter in the GUI "Sources" panel.
type Candidate struct {
	Info     LinkInfo `json:"info"`
	Internet bool     `json:"internet"` // one bound probe succeeded
	Reason   string   `json:"reason,omitempty"`
	Selected bool     `json:"selected"`
	Enabled  bool     `json:"enabled"`
	Primary  bool     `json:"primary"`
}

// WifiNetwork is one visible Wi-Fi network.
type WifiNetwork struct {
	SSID        string `json:"ssid"`
	SignalPct   int    `json:"signalPct"`
	Secure      bool   `json:"secure"`
	HasProfile  bool   `json:"hasProfile"`
	ProfileName string `json:"profileName,omitempty"`
	Connected   bool   `json:"connected"`
}

// ProcessInfo is one running process for the apps lists.
type ProcessInfo struct {
	PID uint32 `json:"pid"`
	Exe string `json:"exe"` // file name, lower case
}

// ---- IPC protocol DTOs (spec 9) ----

// ProtoVersion is bumped on any incompatible IPC change.
const ProtoVersion = 2

// App list names.
const (
	AppListSensitive = "sensitive"
	AppListBulk      = "bulk"
)

// Status is the reply to "status.get".
type Status struct {
	Proto    int            `json:"proto"`
	Build    string         `json:"build"`
	Power    PowerState     `json:"power"`
	Mode     Mode           `json:"mode"`
	Sources  []SourceConfig `json:"sources"`
	Snapshot Snapshot       `json:"snapshot"`
}

// SourceSelection is one element of "sources.set".
type SourceSelection struct {
	GUID    LinkID `json:"guid"`
	Enabled bool   `json:"enabled"`
	Primary bool   `json:"primary"`
}

type PowerArgs struct {
	On bool `json:"on"`
}

type ModeArgs struct {
	Mode Mode `json:"mode"`
}

type CandidatesArgs struct {
	All bool `json:"all"`
}

type SourcesSetArgs struct {
	Sources []SourceSelection `json:"sources"`
}

type WifiArgs struct {
	GUID    LinkID `json:"guid"`
	Profile string `json:"profile,omitempty"`
}

type AppArgs struct {
	List string `json:"list"`
	Exe  string `json:"exe"`
}

// SensitiveArgs is the argument of "sensitive.set"; an empty GUID means automatic.
type SensitiveArgs struct {
	GUID LinkID `json:"guid"`
}

type Apps struct {
	Sensitive []string `json:"sensitive"`
	Bulk      []string `json:"bulk"`
}

// IPC command names.
const (
	CmdStatus           = "status.get"
	CmdPowerSet         = "power.set"
	CmdModeSet          = "mode.set"
	CmdSourcesCands     = "sources.candidates"
	CmdSourcesSet       = "sources.set"
	CmdWifiNetworks     = "wifi.networks"
	CmdWifiConnect      = "wifi.connect"
	CmdFlowsList        = "flows.list"
	CmdAppsList         = "apps.list"
	CmdAppsAdd          = "apps.add"
	CmdAppsRemove       = "apps.remove"
	CmdProcessesList    = "processes.list"
	CmdSensitiveSet     = "sensitive.set"
	EventStats          = "stats"
	EventLinkState      = "link.state"
	EventWarning        = "warning"
	MaxSources          = 4
	WatchdogDNSName     = "watchdog.fespeed.invalid"
	ServiceName         = "fespeed"
	ServiceDisplayName  = "fespeed"
	TunAdapterName      = "fespeed"
	DefaultTunInterface = "fespeed"
)

// NormalizeLinkID returns id in canonical form: upper case, wrapped in braces.
// It returns "" for strings that are not a GUID.
func NormalizeLinkID(id string) LinkID {
	s := id
	if len(s) == 38 && s[0] == '{' && s[37] == '}' {
		s = s[1:37]
	}
	if len(s) != 36 {
		return ""
	}
	b := []byte(s)
	for i, c := range b {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return ""
			}
			continue
		}
		switch {
		case c >= '0' && c <= '9', c >= 'A' && c <= 'F':
		case c >= 'a' && c <= 'f':
			b[i] = c - 'a' + 'A'
		default:
			return ""
		}
	}
	return LinkID("{" + string(b) + "}")
}

// DefaultStableApps are programs whose connections need a stable source rather
// than a fast one (messengers and calls). They seed the "sensitive" apps list
// of a new configuration; the user can edit the list.
var DefaultStableApps = []string{
	"discord.exe",
	"telegram.exe",
	"whatsapp.exe",
	"viber.exe",
	"zoom.exe",
	"ms-teams.exe",
	"teams.exe",
	"skype.exe",
}
