package wfp

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// Fixed identities of fespeed's WFP objects. They live only as long as the
// dynamic session that created them.
var (
	providerID   = wf.ProviderID{Data1: 0x3f6a1c27, Data2: 0x9d4e, Data3: 0x4b1a, Data4: [8]byte{0x8e, 0x52, 0x6c, 0x0d, 0x2f, 0x71, 0xa9, 0x13}}
	sublayerDNS  = wf.SublayerID{Data1: 0x3f6a1c28, Data2: 0x9d4e, Data3: 0x4b1a, Data4: [8]byte{0x8e, 0x52, 0x6c, 0x0d, 0x2f, 0x71, 0xa9, 0x14}}
	sublayerIPv6 = wf.SublayerID{Data1: 0x3f6a1c29, Data2: 0x9d4e, Data3: 0x4b1a, Data4: [8]byte{0x8e, 0x52, 0x6c, 0x0d, 0x2f, 0x71, 0xa9, 0x15}}
)

// Filter weights inside each sublayer: the highest matching filter decides.
const (
	weightDNSBlock   = 1
	weightTunDNS     = 10
	weightApp        = 15
	weightIPv6Block  = 1
	weightIPv6Permit = 10
)

// Sublayer weights: high, so fespeed's blocks are evaluated before other
// software's sublayers. The DNS rules and the IPv6 rules are in separate
// sublayers so that the IPv6 link-local permit can never permit DNS: across
// sublayers a block always beats a (soft) permit.
const (
	sublayerWeightDNS  = 0xFFF0
	sublayerWeightIPv6 = 0xFFEF
)

const dnsPort uint16 = 53

// ipv6Allowed are the remote IPv6 prefixes that stay reachable through a
// managed source (spec 6.10).
var ipv6Allowed = []netip.Prefix{
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("::1/128"),
}

// session is the part of *wf.Session that Firewall uses; tests replace it.
type session interface {
	AddProvider(p *wf.Provider) error
	AddSublayer(sl *wf.Sublayer) error
	AddRule(r *wf.Rule) error
	DeleteRule(id wf.RuleID) error
	Close() error
}

// Variables so tests can run without the Base Filtering Engine.
var (
	openSession = func() (session, error) {
		s, err := wf.New(&wf.Options{
			Name:        "fespeed",
			Description: "fespeed DNS and IPv6 filters",
			Dynamic:     true,
		})
		if err != nil {
			return nil, err
		}
		return s, nil
	}
	appIDOf   = wf.AppID
	newRuleID = func() (wf.RuleID, error) {
		g, err := windows.GenerateGUID()
		return wf.RuleID(g), err
	}
)

var errClosed = errors.New("wfp: firewall is closed")

// Firewall is fespeed's dynamic WFP session. Its methods are safe for
// concurrent use.
type Firewall struct {
	mu   sync.Mutex
	sess session // nil after Close
	ipv6 []wf.RuleID
	log  *slog.Logger
}

// Open creates a dynamic WFP session (wf.New with Dynamic: true), a provider
// and two sublayers with fixed GUIDs, and on FWPM_LAYER_ALE_AUTH_CONNECT_V4
// and _V6: BLOCK remote port 53 (UDP and TCP; no protocol condition) unless
// loopback (weight 1); PERMIT remote port 53 when the local interface is
// tunLUID (weight 10); PERMIT when the ALE app id is appPath (weight 15).
// The local interface is the one the route picks, so DNS to a resolver that
// is on-link on a source (for example the router) is blocked (see doc.go).
// On any failure the session is closed, which removes whatever was added.
func Open(appPath string, tunLUID uint64, log *slog.Logger) (*Firewall, error) {
	if log == nil {
		log = slog.Default()
	}
	if appPath == "" {
		return nil, errors.New("wfp: open: empty app path")
	}
	if tunLUID == 0 {
		return nil, errors.New("wfp: open: TUN LUID is 0")
	}
	appID, err := appIDOf(appPath)
	if err != nil {
		return nil, fmt.Errorf("wfp: open: app id of %s: %w", appPath, err)
	}
	sess, err := openSession()
	if err != nil {
		return nil, fmt.Errorf("wfp: open session: %w", err)
	}
	f := &Firewall{sess: sess, log: log}
	if err := f.install(appID, tunLUID); err != nil {
		if cerr := sess.Close(); cerr != nil {
			log.Warn("wfp: close session after failed open", "err", cerr)
		}
		return nil, fmt.Errorf("wfp: open: %w", err)
	}
	log.Info("wfp: DNS filters installed", "tunLUID", tunLUID)
	return f, nil
}

func (f *Firewall) install(appID string, tunLUID uint64) error {
	if err := f.sess.AddProvider(&wf.Provider{
		ID:          providerID,
		Name:        "fespeed",
		Description: "fespeed traffic balancer",
	}); err != nil {
		return fmt.Errorf("add provider: %w", err)
	}
	for _, sl := range []*wf.Sublayer{
		{ID: sublayerDNS, Name: "fespeed DNS", Description: "DNS only through the fespeed TUN", Provider: providerID, Weight: sublayerWeightDNS},
		{ID: sublayerIPv6, Name: "fespeed IPv6", Description: "No IPv6 through fespeed sources", Provider: providerID, Weight: sublayerWeightIPv6},
	} {
		if err := f.sess.AddSublayer(sl); err != nil {
			return fmt.Errorf("add sublayer %s: %w", sl.Name, err)
		}
	}
	for _, r := range dnsRules(appID, tunLUID) {
		if err := f.addRule(r); err != nil {
			return fmt.Errorf("add rule %q: %w", r.Name, err)
		}
	}
	return nil
}

// dnsRules builds the port 53 rules of Open for both connect layers.
func dnsRules(appID string, tunLUID uint64) []*wf.Rule {
	var rules []*wf.Rule
	for _, layer := range []struct {
		id   wf.LayerID
		name string
	}{
		{wf.LayerALEAuthConnectV4, "IPv4"},
		{wf.LayerALEAuthConnectV6, "IPv6"},
	} {
		rules = append(rules,
			&wf.Rule{
				Name:     "fespeed: block DNS (" + layer.name + ")",
				Layer:    layer.id,
				Sublayer: sublayerDNS,
				Weight:   weightDNSBlock,
				Action:   wf.ActionBlock,
				Conditions: []*wf.Match{
					{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: dnsPort},
					{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsNoneSet, Value: wf.ConditionFlagIsLoopback},
				},
			},
			&wf.Rule{
				Name:     "fespeed: permit DNS via TUN (" + layer.name + ")",
				Layer:    layer.id,
				Sublayer: sublayerDNS,
				Weight:   weightTunDNS,
				Action:   wf.ActionPermit,
				Conditions: []*wf.Match{
					{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: dnsPort},
					{Field: wf.FieldIPLocalInterface, Op: wf.MatchTypeEqual, Value: tunLUID},
				},
			},
			&wf.Rule{
				Name:     "fespeed: permit fespeed.exe (" + layer.name + ")",
				Layer:    layer.id,
				Sublayer: sublayerDNS,
				Weight:   weightApp,
				Action:   wf.ActionPermit,
				Conditions: []*wf.Match{
					{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: appID},
				},
			},
		)
	}
	return rules
}

// ipv6Rules builds the IPv6 block for luids on the outbound and inbound ALE
// layers, with the permits for ipv6Allowed above the blocks.
func ipv6Rules(luids []uint64) []*wf.Rule {
	var rules []*wf.Rule
	for _, layer := range []struct {
		id   wf.LayerID
		name string
	}{
		{wf.LayerALEAuthConnectV6, "connect"},
		{wf.LayerALEAuthRecvAcceptV6, "accept"},
	} {
		for _, p := range ipv6Allowed {
			rules = append(rules, &wf.Rule{
				Name:     "fespeed: permit IPv6 " + p.String() + " (" + layer.name + ")",
				Layer:    layer.id,
				Sublayer: sublayerIPv6,
				Weight:   weightIPv6Permit,
				Action:   wf.ActionPermit,
				Conditions: []*wf.Match{
					{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: p},
				},
			})
		}
		for _, luid := range luids {
			rules = append(rules, &wf.Rule{
				Name:     fmt.Sprintf("fespeed: block IPv6 on %#x (%s)", luid, layer.name),
				Layer:    layer.id,
				Sublayer: sublayerIPv6,
				Weight:   weightIPv6Block,
				Action:   wf.ActionBlock,
				Conditions: []*wf.Match{
					{Field: wf.FieldIPLocalInterface, Op: wf.MatchTypeEqual, Value: luid},
				},
			})
		}
	}
	return rules
}

// addRule gives r a fresh ID and our provider, then adds it. Callers hold
// f.mu or own f exclusively.
func (f *Firewall) addRule(r *wf.Rule) error {
	id, err := newRuleID()
	if err != nil {
		return fmt.Errorf("rule id: %w", err)
	}
	r.ID = id
	r.Provider = providerID
	return f.sess.AddRule(r)
}

// SetIPv6Block replaces the IPv6 block rules: on ALE_AUTH_CONNECT_V6 and
// ALE_AUTH_RECV_ACCEPT_V6, BLOCK when the local interface is in luids, with
// higher-weight PERMIT for remote fe80::/10, ff00::/8 and ::1. Zero and
// duplicate LUIDs are ignored; an empty set removes every IPv6 rule. The new
// rules are added before the old ones are removed, so there is no gap; when
// adding fails the old rules stay in place.
func (f *Firewall) SetIPv6Block(luids []uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sess == nil {
		return errClosed
	}
	luids = uniqueLUIDs(luids)
	var added []wf.RuleID
	if len(luids) > 0 {
		for _, r := range ipv6Rules(luids) {
			if err := f.addRule(r); err != nil {
				// Rules the rollback cannot remove stay tracked, so the
				// next call deletes them.
				f.ipv6 = append(f.ipv6, f.deleteRules(added)...)
				return fmt.Errorf("wfp: set ipv6 block: add rule %q: %w", r.Name, err)
			}
			added = append(added, r.ID)
		}
	}
	stale := f.deleteRules(f.ipv6)
	// Rules that could not be deleted are kept on the list and retried on
	// the next call; they disappear with the session at the latest.
	f.ipv6 = append(added, stale...)
	f.log.Debug("wfp: IPv6 block updated", "interfaces", len(luids), "rules", len(added))
	if len(stale) > 0 {
		return fmt.Errorf("wfp: set ipv6 block: %d old rules could not be removed", len(stale))
	}
	return nil
}

// deleteRules removes ids and returns the ones that could not be removed.
func (f *Firewall) deleteRules(ids []wf.RuleID) (failed []wf.RuleID) {
	for _, id := range ids {
		if err := f.sess.DeleteRule(id); err != nil {
			f.log.Warn("wfp: delete rule", "rule", id.String(), "err", err)
			failed = append(failed, id)
		}
	}
	return failed
}

// Close ends the dynamic session; Windows removes every filter, sublayer and
// the provider with it. Further calls do nothing.
func (f *Firewall) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sess == nil {
		return nil
	}
	err := f.sess.Close()
	f.sess = nil
	f.ipv6 = nil
	if err != nil {
		return fmt.Errorf("wfp: close: %w", err)
	}
	f.log.Info("wfp: filters removed")
	return nil
}

// uniqueLUIDs returns the non-zero LUIDs of in, first occurrence kept.
func uniqueLUIDs(in []uint64) []uint64 {
	out := make([]uint64, 0, len(in))
	seen := make(map[uint64]bool, len(in))
	for _, l := range in {
		if l == 0 || seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, l)
	}
	return out
}
