package dnsproxy

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

// localZones are resolved by the DNS servers of the primary source: private
// names and the reverse zones of RFC 1918 and link-local IPv4 space.
var localZones = func() []string {
	z := []string{"lan.", "home.arpa.", "10.in-addr.arpa.", "168.192.in-addr.arpa.", "254.169.in-addr.arpa."}
	for i := 16; i <= 31; i++ {
		z = append(z, fmt.Sprintf("%d.172.in-addr.arpa.", i))
	}
	return z
}()

// isLocalName reports whether name (canonical: lower case, fully qualified)
// belongs to the local network: a single label, a name under a localZones
// entry or under one of the connection-specific suffixes.
func isLocalName(name string, suffixes []string) bool {
	if dns.CountLabel(name) == 1 {
		return true
	}
	for _, z := range localZones {
		if dns.IsSubDomain(z, name) {
			return true
		}
	}
	for _, sfx := range suffixes {
		sfx = strings.Trim(sfx, ".")
		if sfx != "" && dns.IsSubDomain(dns.CanonicalName(sfx), name) {
			return true
		}
	}
	return false
}

func (s *Server) localSuffixes() []string {
	if s.o.LocalSuffixes == nil {
		return nil
	}
	return s.o.LocalSuffixes()
}

// resolveLocal asks every DNS server of the primary source at once, over UDP
// through DialPrimary. The first positive answer wins; a negative one is
// returned after localGrace if no positive answer follows, because the DHCP
// list often mixes the router with public resolvers that know nothing of
// local names. It returns nil (SERVFAIL) when no server answers in time, and
// an error only when ctx ends.
func (s *Server) resolveLocal(ctx context.Context, q dns.Question) (*dns.Msg, error) {
	var servers []netip.AddrPort
	if s.o.PrimaryDNS != nil {
		servers = dnsServers(s.o.PrimaryDNS())
	}
	if len(servers) == 0 || s.o.DialPrimary == nil {
		s.log.Debug("dnsproxy: no DNS server for a local name", "name", q.Name)
		return nil, nil
	}
	lctx, cancel := context.WithTimeout(ctx, s.t.localTimeout)
	defer cancel()
	req := newQuery(q, false)
	attempts := make([]attempt, len(servers))
	for i, srv := range servers {
		attempts[i] = func(ctx context.Context) (*dns.Msg, error) {
			return exchangeDNS(ctx, s.o.DialPrimary, srv, req)
		}
	}
	m, err := gather(lctx, attempts, positive, s.t.localGrace)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		s.log.Debug("dnsproxy: local name not resolved", "name", q.Name, "err", err)
		return nil, nil
	}
	return m, nil
}

// dnsServers turns DHCP DNS addresses into port 53 endpoints, keeping IPv4
// only (fespeed carries no IPv6, spec 6.10).
func dnsServers(addrs []netip.Addr) []netip.AddrPort {
	var out []netip.AddrPort
	for _, a := range addrs {
		a = a.Unmap()
		if a.Is4() && !a.IsUnspecified() {
			out = append(out, netip.AddrPortFrom(a, 53))
		}
	}
	return out
}
