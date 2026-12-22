package links

import (
	"strings"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// Reasons shown in the GUI for adapters that cannot be used as sources.
const (
	ReasonOwnAdapter     = "это адаптер fespeed"
	ReasonLoopback       = "петлевой интерфейс"
	ReasonVirtual        = "служебный виртуальный интерфейс"
	ReasonTunnel         = "туннельный интерфейс"
	ReasonNotConnected   = "нет подключения"
	ReasonNoIPv4         = "нет IPv4-адреса"
	ReasonAPIPA          = "нет адреса от сети (APIPA)"
	ReasonNoDefaultRoute = "нет шлюза по умолчанию"
	ReasonForwarding     = "включена раздача (ICS)"
)

// Eligible implements the candidate rule of spec 6.12: not fespeed's own
// adapter, IfType not 24 (loopback), 53 or 131, operationally up, a non-APIPA
// IPv4 address, a 0.0.0.0/0 route on the adapter and IPv4 forwarding off.
// Known overlays stay eligible; the GUI hides them via LinkInfo.Hidden.
// When ok is false, reason is a Russian text for the GUI.
func Eligible(info model.LinkInfo) (ok bool, reason string) {
	switch {
	case strings.EqualFold(info.Alias, ownAlias):
		return false, ReasonOwnAdapter
	case info.IfType == ifTypeLoopback:
		return false, ReasonLoopback
	case info.IfType == ifTypePropVirtual:
		return false, ReasonVirtual
	case info.IfType == ifTypeTunnel:
		return false, ReasonTunnel
	case !info.OperUp:
		return false, ReasonNotConnected
	case !info.IPv4.Is4():
		return false, ReasonNoIPv4
	case model.IsAPIPA(info.IPv4):
		return false, ReasonAPIPA
	case !info.HasDefaultRoute:
		return false, ReasonNoDefaultRoute
	case info.Forwarding:
		return false, ReasonForwarding
	}
	return true, ""
}
