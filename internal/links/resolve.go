package links

import (
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// Resolve maps configured sources to the adapters present now (spec 6.12).
//
// A source whose GUID is present is returned in found, keyed by its configured
// GUID. For a source whose GUID is absent, Resolve looks at the adapters that
// no source names by GUID; when exactly one of them matches the source's
// fingerprint (equal component ID and, when both have one, equal USB VID/PID),
// it is returned in adopted, keyed by the configured GUID. When several
// adapters match, the stored description breaks the tie (ignoring case and the
// " #N" suffix Windows adds to repeated instances); a lone match is adopted
// even if its description changed. An adapter claimed by two absent sources is
// ambiguous and adopted by neither. GUIDs are compared in canonical form.
// found and adopted are never nil and never share a key.
//
// Resolve has no memory, so it cannot tell a new adapter from one that was
// there all along, as spec 6.12 requires: its adopted result is a fingerprint
// match only and must not be stored or used for traffic. A caller that acts on
// an adoption uses a Resolver instead.
func Resolve(sources []model.SourceConfig, infos []model.LinkInfo) (found map[model.LinkID]model.LinkInfo, adopted map[model.LinkID]model.LinkInfo) {
	return resolve(sources, infos, nil)
}

// StartWindow is how long after its first listing a Resolver takes every
// adapter it lists as one that was there before it started. Such an adapter is
// never adopted: at boot a source adapter may enumerate after an identical
// one the user did not choose, and an adapter already present when the service
// starts is not known to be new.
const StartWindow = 20 * time.Second

// Resolver is Resolve with the memory spec 6.12 needs to adopt only "ровно
// один новый адаптер". For a source whose GUID is absent it skips every
// adapter that was listed at the same time as the source's GUID during the
// run (a device that existed alongside the source cannot be the source coming
// back: this covers disable, unplug, driver restart and resume in any order of
// re-enumeration) and every adapter it listed within StartWindow of its first
// listing. A device re-plugged into another port gets a GUID that never
// coexisted with the old one, so it is still adopted.
//
// The zero value is ready to use. A Resolver is not safe for concurrent use;
// it is meant to be owned by the loop that lists the adapters.
type Resolver struct {
	start   time.Time
	started bool
	// early holds the adapters listed within StartWindow of the first listing.
	early map[model.LinkID]bool
	// coexisted maps a source GUID to the adapters listed together with it.
	coexisted map[model.LinkID]map[model.LinkID]bool
}

// Resolve records which adapters infos, listed at now, shows together with
// each present source, then resolves like the package-level Resolve with the
// candidates restricted to new adapters (see Resolver). GUIDs are compared and
// recorded in canonical form. Call it with every listing, in time order, so
// the history stays complete.
func (r *Resolver) Resolve(now time.Time, sources []model.SourceConfig, infos []model.LinkInfo) (found, adopted map[model.LinkID]model.LinkInfo) {
	if !r.started {
		r.start, r.started = now, true
		r.early = make(map[model.LinkID]bool)
		r.coexisted = make(map[model.LinkID]map[model.LinkID]bool)
	}
	present := make(map[model.LinkID]bool, len(infos))
	for _, info := range infos {
		if id := model.NormalizeLinkID(string(info.ID)); id != "" {
			present[id] = true
		}
	}
	if now.Before(r.start.Add(StartWindow)) {
		for id := range present {
			r.early[id] = true
		}
	}
	for _, s := range sources {
		sid := model.NormalizeLinkID(string(s.GUID))
		if !present[sid] {
			continue
		}
		seen := r.coexisted[sid]
		if seen == nil {
			seen = make(map[model.LinkID]bool)
			r.coexisted[sid] = seen
		}
		for id := range present {
			if id != sid {
				seen[id] = true
			}
		}
	}
	return resolve(sources, infos, func(s model.SourceConfig, info model.LinkInfo) bool {
		id := model.NormalizeLinkID(string(info.ID))
		return id != "" && !r.early[id] && !r.coexisted[model.NormalizeLinkID(string(s.GUID))][id]
	})
}

// resolve implements Resolve. isNew, when not nil, limits the adoption
// candidates of an absent source to the adapters it accepts.
func resolve(sources []model.SourceConfig, infos []model.LinkInfo, isNew func(model.SourceConfig, model.LinkInfo) bool) (found map[model.LinkID]model.LinkInfo, adopted map[model.LinkID]model.LinkInfo) {
	found = make(map[model.LinkID]model.LinkInfo)
	adopted = make(map[model.LinkID]model.LinkInfo)

	byID := make(map[model.LinkID]int, len(infos))
	for i, info := range infos {
		if id := model.NormalizeLinkID(string(info.ID)); id != "" {
			byID[id] = i
		}
	}

	// Adapters named by any configured source are never adoption candidates.
	claimed := make(map[int]bool)
	var missing []model.SourceConfig
	for _, s := range sources {
		i, ok := byID[model.NormalizeLinkID(string(s.GUID))]
		if !ok {
			missing = append(missing, s)
			continue
		}
		claimed[i] = true
		found[s.GUID] = infos[i]
	}

	// For each missing source, the single matching unclaimed adapter.
	choice := make(map[model.LinkID]int)
	wanted := make(map[int]int) // adapter index -> number of sources that want it
	for _, s := range missing {
		var matches []int
		for i, info := range infos {
			if !claimed[i] && (isNew == nil || isNew(s, info)) && fingerprintMatches(s.Fingerprint, info.Fingerprint) {
				matches = append(matches, i)
			}
		}
		if len(matches) > 1 && s.Fingerprint.Description != "" {
			// Spec 6.12 also names the description: keep the adapters
			// that still carry the stored one.
			var same []int
			for _, i := range matches {
				if sameDescription(s.Fingerprint.Description, infos[i].Fingerprint.Description) {
					same = append(same, i)
				}
			}
			matches = same
		}
		if len(matches) == 1 {
			choice[s.GUID] = matches[0]
			wanted[matches[0]]++
		}
	}
	for guid, i := range choice {
		if wanted[i] == 1 {
			adopted[guid] = infos[i]
		}
	}
	return found, adopted
}
