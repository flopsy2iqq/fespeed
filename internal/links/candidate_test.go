package links

import (
	"net/netip"
	"testing"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

func goodLink() model.LinkInfo {
	return model.LinkInfo{
		ID:              "{1A2B3C4D-1111-4A01-8B01-0123456789A1}",
		Alias:           "Ethernet 2",
		Description:     "Intel(R) Ethernet Connection (7) I219-V",
		LUID:            1688849860263936,
		IfIndex:         8,
		IfType:          6,
		Kind:            model.KindEthernet,
		OperUp:          true,
		IPv4:            netip.MustParseAddr("192.168.3.10"),
		PrefixLen:       24,
		Gateway:         netip.MustParseAddr("192.168.3.1"),
		HasDefaultRoute: true,
		Metric:          25,
	}
}

func TestEligible(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*model.LinkInfo)
		ok     bool
		reason string
	}{
		{"usable ethernet", func(*model.LinkInfo) {}, true, ""},
		{"hidden overlay stays eligible", func(l *model.LinkInfo) { l.Hidden = true; l.Alias = "Radmin VPN" }, true, ""},
		{"weak host send alone does not exclude", func(l *model.LinkInfo) { l.WeakHostSend = true }, true, ""},
		{"our own adapter", func(l *model.LinkInfo) { l.Alias = "fespeed" }, false, ReasonOwnAdapter},
		{"our own adapter alias case", func(l *model.LinkInfo) { l.Alias = "FESPEED" }, false, ReasonOwnAdapter},
		{"loopback", func(l *model.LinkInfo) { l.IfType = 24 }, false, ReasonLoopback},
		{"proprietary virtual", func(l *model.LinkInfo) { l.IfType = 53 }, false, ReasonVirtual},
		{"tunnel", func(l *model.LinkInfo) { l.IfType = 131 }, false, ReasonTunnel},
		{"not connected", func(l *model.LinkInfo) { l.OperUp = false }, false, ReasonNotConnected},
		{"not connected wins over missing address", func(l *model.LinkInfo) {
			l.OperUp = false
			l.IPv4 = netip.Addr{}
		}, false, ReasonNotConnected},
		{"no ipv4", func(l *model.LinkInfo) { l.IPv4 = netip.Addr{} }, false, ReasonNoIPv4},
		{"ipv6 in ipv4 field", func(l *model.LinkInfo) { l.IPv4 = netip.MustParseAddr("2001:db8::1") }, false, ReasonNoIPv4},
		{"apipa", func(l *model.LinkInfo) { l.IPv4 = netip.MustParseAddr("169.254.12.7") }, false, ReasonAPIPA},
		{"no default route", func(l *model.LinkInfo) { l.HasDefaultRoute = false }, false, ReasonNoDefaultRoute},
		{"forwarding (ics)", func(l *model.LinkInfo) { l.Forwarding = true }, false, ReasonForwarding},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := goodLink()
			tt.mutate(&info)
			ok, reason := Eligible(info)
			if ok != tt.ok || reason != tt.reason {
				t.Errorf("Eligible() = (%v, %q), want (%v, %q)", ok, reason, tt.ok, tt.reason)
			}
		})
	}
}

func TestEligibleReasonsAreRussianAndDistinct(t *testing.T) {
	reasons := []string{ReasonOwnAdapter, ReasonLoopback, ReasonVirtual, ReasonTunnel, ReasonNotConnected,
		ReasonNoIPv4, ReasonAPIPA, ReasonNoDefaultRoute, ReasonForwarding}
	seen := map[string]bool{}
	for _, r := range reasons {
		if r == "" {
			t.Fatal("empty reason")
		}
		if seen[r] {
			t.Errorf("duplicate reason %q", r)
		}
		seen[r] = true
		cyr := false
		for _, c := range r {
			if c >= 'а' && c <= 'я' {
				cyr = true
				break
			}
		}
		if !cyr {
			t.Errorf("reason %q is not Russian", r)
		}
	}
	// The plan names these exact texts for the GUI.
	for _, want := range []string{"нет подключения", "нет IPv4-адреса", "нет шлюза по умолчанию", "включена раздача (ICS)"} {
		if !seen[want] {
			t.Errorf("missing reason %q", want)
		}
	}
}
