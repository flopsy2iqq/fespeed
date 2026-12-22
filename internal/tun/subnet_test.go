package tun

import (
	"errors"
	"net/netip"
	"testing"
)

func TestSubnetCandidatesOrder(t *testing.T) {
	want := []string{"172.19.0.0/30", "10.255.255.248/30", "198.18.255.252/30"}
	if len(SubnetCandidates) != len(want) {
		t.Fatalf("SubnetCandidates = %v, want %v", SubnetCandidates, want)
	}
	for i, w := range want {
		if got := SubnetCandidates[i].String(); got != w {
			t.Errorf("SubnetCandidates[%d] = %s, want %s", i, got, w)
		}
	}
}

func TestPickSubnet(t *testing.T) {
	tests := []struct {
		name     string
		existing []string
		want     string // "" means ErrNoSubnet
	}{
		{"nothing on the machine", nil, "172.19.0.0/30"},
		{"unrelated LAN", []string{"192.168.1.0/24", "127.0.0.0/8"}, "172.19.0.0/30"},
		{"adjacent /30 does not overlap", []string{"172.19.0.4/30"}, "172.19.0.0/30"},
		{"docker-like 172.16/12 covers the first", []string{"172.16.0.0/12"}, "10.255.255.248/30"},
		{"host route inside the first", []string{"172.19.0.2/32"}, "10.255.255.248/30"},
		{"first two taken", []string{"172.19.0.0/16", "10.0.0.0/8"}, "198.18.255.252/30"},
		{"benchmark range taken too", []string{"172.19.0.0/16", "10.0.0.0/8", "198.18.0.0/15"}, ""},
		{"IPv6 prefixes are ignored", []string{"::/0", "fe80::/10"}, "172.19.0.0/30"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var existing []netip.Prefix
			for _, s := range tt.existing {
				existing = append(existing, netip.MustParsePrefix(s))
			}
			got, err := PickSubnet(existing)
			if tt.want == "" {
				if !errors.Is(err, ErrNoSubnet) {
					t.Fatalf("PickSubnet = %v, %v; want ErrNoSubnet", got, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("PickSubnet: %v", err)
			}
			if got.String() != tt.want {
				t.Fatalf("PickSubnet = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestPickSubnetIgnoresInvalidPrefix(t *testing.T) {
	got, err := PickSubnet([]netip.Prefix{{}})
	if err != nil || got.String() != "172.19.0.0/30" {
		t.Fatalf("PickSubnet = %v, %v", got, err)
	}
}

func TestSubnetConflicts(t *testing.T) {
	routes := []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/0"),     // default route: covers everything, not a conflict
		netip.MustParsePrefix("0.0.0.0/1"),     // split default of another VPN
		netip.MustParsePrefix("128.0.0.0/1"),   // split default of another VPN
		netip.MustParsePrefix("172.16.0.0/12"), // real conflict
		netip.MustParsePrefix("224.0.0.0/4"),   // shorter than /8: skipped, cannot hold a LAN
		netip.MustParsePrefix("::/0"),          // IPv6 is ignored
		netip.MustParsePrefix("10.0.0.0/8"),    // real conflict
		netip.MustParsePrefix("255.255.255.255/32"),
	}
	addrs := []netip.Prefix{
		netip.MustParsePrefix("192.168.1.10/24"),
		netip.MustParsePrefix("fe80::1/64"),
	}
	got := subnetConflicts(routes, addrs)
	want := map[string]bool{
		"172.16.0.0/12":      true,
		"10.0.0.0/8":         true,
		"255.255.255.255/32": true,
		"192.168.1.0/24":     true,
	}
	if len(got) != len(want) {
		t.Fatalf("subnetConflicts = %v, want %d prefixes", got, len(want))
	}
	for _, p := range got {
		if !want[p.String()] {
			t.Errorf("unexpected prefix %s in %v", p, got)
		}
	}
}

func TestHosts(t *testing.T) {
	tun, dns, err := hosts(netip.MustParsePrefix("172.19.0.0/30"))
	if err != nil {
		t.Fatal(err)
	}
	if tun.String() != "172.19.0.1" || dns.String() != "172.19.0.2" {
		t.Fatalf("hosts = %s, %s", tun, dns)
	}
	// An unmasked prefix still yields the hosts of its network.
	tun, dns, err = hosts(netip.MustParsePrefix("10.255.255.250/30"))
	if err != nil {
		t.Fatal(err)
	}
	if tun.String() != "10.255.255.249" || dns.String() != "10.255.255.250" {
		t.Fatalf("hosts = %s, %s", tun, dns)
	}
	for _, bad := range []string{"fd00::/64", "172.19.0.0/31", "172.19.0.1/32"} {
		if _, _, err := hosts(netip.MustParsePrefix(bad)); err == nil {
			t.Errorf("hosts(%s): want error", bad)
		}
	}
	if _, _, err := hosts(netip.Prefix{}); err == nil {
		t.Error("hosts(invalid): want error")
	}
}
