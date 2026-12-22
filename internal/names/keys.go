package names

import (
	"net/netip"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// SiteKey returns the site key of host (spec 6.2): its eTLD+1 by the Public
// Suffix List, in lower case. It returns "" for an empty host, an IP literal,
// a malformed name, or a name that is itself a public suffix.
func SiteKey(host string) string {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "" {
		return ""
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	if !validHostname(h) {
		return ""
	}
	key, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil {
		return ""
	}
	return key
}

// SubnetKey returns the key used when no name is known: the /24 of an IPv4
// address ("a.b.c.0/24") or the /48 of an IPv6 address ("x:x:x::/48").
func SubnetKey(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	ip = ip.Unmap().WithZone("")
	bits := 48
	if ip.Is4() {
		bits = 24
	}
	p, err := ip.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

// KeyFor returns SiteKey(host) when it is not empty, else SubnetKey(ip).
func KeyFor(host string, ip netip.Addr) string {
	if k := SiteKey(host); k != "" {
		return k
	}
	return SubnetKey(ip)
}

// validHostname accepts lower-case ASCII names made of 1-63 character labels
// of letters, digits, '-' and '_' (seen in real DNS names), at most 253
// characters long, whose last label is not all digits.
func validHostname(h string) bool {
	if len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// normalizeName lower-cases name and removes a trailing dot. It returns "" for
// names that cannot identify a host: empty ones and IP literals.
func normalizeName(name string) string {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if n == "" {
		return ""
	}
	if _, err := netip.ParseAddr(n); err == nil {
		return ""
	}
	return n
}
