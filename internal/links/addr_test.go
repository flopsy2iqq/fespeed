package links

import (
	"net/netip"
	"testing"
)

func ua(s string, bits int, dad int32) unicastAddr {
	return unicastAddr{Addr: netip.MustParseAddr(s), Bits: bits, Dad: dad}
}

func TestPickIPv4(t *testing.T) {
	tests := []struct {
		name     string
		in       []unicastAddr
		want     string
		wantBits int
	}{
		{"none", nil, "", 0},
		{"ipv6 only", []unicastAddr{ua("fe80::1", 64, dadPreferred)}, "", 0},
		{"single", []unicastAddr{ua("192.168.3.10", 24, dadPreferred)}, "192.168.3.10", 24},
		{"apipa only", []unicastAddr{ua("169.254.7.7", 16, dadPreferred)}, "169.254.7.7", 16},
		{"non-apipa wins", []unicastAddr{ua("169.254.7.7", 16, dadPreferred), ua("192.168.42.5", 24, dadPreferred)}, "192.168.42.5", 24},
		{"preferred wins over tentative", []unicastAddr{ua("10.0.0.2", 8, dadTentative), ua("10.0.0.3", 8, dadPreferred)}, "10.0.0.3", 8},
		{"non-apipa tentative beats preferred apipa", []unicastAddr{ua("169.254.7.7", 16, dadPreferred), ua("10.0.0.2", 8, dadTentative)}, "10.0.0.2", 8},
		{"first of equals", []unicastAddr{ua("10.0.0.2", 8, dadPreferred), ua("10.0.0.3", 8, dadPreferred)}, "10.0.0.2", 8},
		{"mapped ipv4 unmapped", []unicastAddr{ua("::ffff:192.168.1.2", 24, dadPreferred)}, "192.168.1.2", 24},
		{"duplicate address skipped", []unicastAddr{ua("10.0.0.2", 8, dadDuplicate)}, "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, bits := pickIPv4(tt.in)
			want := netip.Addr{}
			if tt.want != "" {
				want = netip.MustParseAddr(tt.want)
			}
			if got != want || bits != tt.wantBits {
				t.Errorf("pickIPv4() = %v/%d, want %v/%d", got, bits, want, tt.wantBits)
			}
		})
	}
}

func TestHasGlobalIPv6(t *testing.T) {
	tests := []struct {
		name string
		in   []unicastAddr
		want bool
	}{
		{"none", nil, false},
		{"ipv4 only", []unicastAddr{ua("192.168.3.10", 24, dadPreferred)}, false},
		{"link local", []unicastAddr{ua("fe80::1c2d:3e4f:5a6b:7c8d", 64, dadPreferred)}, false},
		{"ula (speedify)", []unicastAddr{ua("fd12:3456:789a::1", 64, dadPreferred)}, false},
		{"global", []unicastAddr{ua("2a00:1450:4010:c05::8b", 64, dadPreferred)}, true},
		{"global deprecated still counts", []unicastAddr{ua("2a00:1450:4010:c05::8b", 64, dadDeprecated)}, true},
		{"global tentative does not count", []unicastAddr{ua("2a00:1450:4010:c05::8b", 64, dadTentative)}, false},
		{"global among others", []unicastAddr{ua("fe80::1", 64, dadPreferred), ua("192.168.0.2", 24, dadPreferred), ua("2001:db8::5", 64, dadPreferred)}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasGlobalIPv6(tt.in); got != tt.want {
				t.Errorf("hasGlobalIPv6() = %v, want %v", got, tt.want)
			}
		})
	}
}
