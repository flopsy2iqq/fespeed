package links

import (
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

const (
	guidEth     model.LinkID = "{1A2B3C4D-1111-4A01-8B01-0123456789A1}"
	guidPhone   model.LinkID = "{0A2B3C4D-2222-4A02-8B02-0123456789A2}"
	guidPhone2  model.LinkID = "{7A2B3C4D-3333-4A03-8B03-0123456789A3}"
	guidNew     model.LinkID = "{5A2B3C4D-4444-4A04-8B04-0123456789A4}"
	guidNew2    model.LinkID = "{1D1CE590-0F9C-420E-9329-39DB34F83C78}"
	guidDongleA model.LinkID = "{6F1C2A9E-3B4D-4E8F-9A7B-1C2D3E4F5A6B}"
	guidDongleB model.LinkID = "{9E8D7C6B-5A49-4382-8170-6F5E4D3C2B1A}"
)

const (
	rndisComponent  = `USB\Class_ef&SubClass_04&Prot_01`
	dongleComponent = `USB\VID_0BDA&PID_8179`
)

func ethInfo() model.LinkInfo {
	return model.LinkInfo{ID: guidEth, Alias: "Ethernet 2", Fingerprint: model.Fingerprint{ComponentID: `PCI\VEN_8086&DEV_15BC`}}
}

func phoneInfo(id model.LinkID, vidpid string) model.LinkInfo {
	return model.LinkInfo{ID: id, Alias: "Ethernet 3", Fingerprint: model.Fingerprint{
		ComponentID: rndisComponent, Description: "Remote NDIS based Internet Sharing Device", USBVidPid: vidpid}}
}

func src(id model.LinkID, componentID, vidpid string) model.SourceConfig {
	return model.SourceConfig{GUID: id, Enabled: true, Fingerprint: model.Fingerprint{ComponentID: componentID, USBVidPid: vidpid}}
}

// srcDesc is src with a stored adapter description.
func srcDesc(id model.LinkID, componentID, vidpid, desc string) model.SourceConfig {
	s := src(id, componentID, vidpid)
	s.Fingerprint.Description = desc
	return s
}

// dongleInfo is one of two identical USB Wi-Fi dongles.
func dongleInfo(id model.LinkID) model.LinkInfo {
	return model.LinkInfo{ID: id, Alias: "Беспроводная сеть 2", Fingerprint: model.Fingerprint{
		ComponentID: dongleComponent, Description: "Realtek RTL8188EU Wireless LAN 802.11n USB 2.0 Network Adapter", USBVidPid: "VID_0BDA&PID_8179"}}
}

func dongleSrc(id model.LinkID) model.SourceConfig {
	return model.SourceConfig{GUID: id, Enabled: true, Fingerprint: dongleInfo(id).Fingerprint}
}

// withDesc returns info with another adapter description.
func withDesc(info model.LinkInfo, desc string) model.LinkInfo {
	info.Description = desc
	info.Fingerprint.Description = desc
	return info
}

func TestResolveGUIDMatch(t *testing.T) {
	sources := []model.SourceConfig{src(guidEth, `PCI\VEN_8086&DEV_15BC`, ""), src(guidPhone, rndisComponent, "VID_2A70&PID_9024")}
	infos := []model.LinkInfo{phoneInfo(guidPhone, "VID_2A70&PID_9024"), ethInfo()}
	found, adopted := Resolve(sources, infos)
	if len(found) != 2 || found[guidEth].ID != guidEth || found[guidPhone].ID != guidPhone {
		t.Fatalf("found = %v", found)
	}
	if len(adopted) != 0 {
		t.Fatalf("adopted = %v, want empty", adopted)
	}
}

func TestResolveGUIDMatchIgnoresCase(t *testing.T) {
	lower := model.LinkID("{1a2b3c4d-1111-4a01-8b01-0123456789a1}")
	found, _ := Resolve([]model.SourceConfig{src(lower, "", "")}, []model.LinkInfo{ethInfo()})
	if got, ok := found[lower]; !ok || got.ID != guidEth {
		t.Fatalf("found = %v, want key %s -> %s", found, lower, guidEth)
	}
}

func TestResolveEmptyInputs(t *testing.T) {
	check := func(name string, found, adopted map[model.LinkID]model.LinkInfo) {
		t.Helper()
		if found == nil || adopted == nil {
			t.Fatalf("%s: maps must be non-nil", name)
		}
		if len(found) != 0 || len(adopted) != 0 {
			t.Fatalf("%s: maps must be empty", name)
		}
	}
	found, adopted := Resolve(nil, nil)
	check("Resolve", found, adopted)
	var r Resolver
	found, adopted = r.Resolve(t0, nil, nil)
	check("Resolver", found, adopted)
}

func TestResolveAdoption(t *testing.T) {
	tests := []struct {
		name    string
		sources []model.SourceConfig
		infos   []model.LinkInfo
		want    map[model.LinkID]model.LinkID // configured GUID -> adopted adapter GUID
	}{
		{
			name:    "single fingerprint match is adopted",
			sources: []model.SourceConfig{src(guidPhone, rndisComponent, "VID_2A70&PID_9024")},
			infos:   []model.LinkInfo{ethInfo(), phoneInfo(guidNew, "VID_2A70&PID_9024")},
			want:    map[model.LinkID]model.LinkID{guidPhone: guidNew},
		},
		{
			name:    "component id compare ignores case",
			sources: []model.SourceConfig{src(guidPhone, `usb\class_EF&subclass_04&prot_01`, "vid_2a70&pid_9024")},
			infos:   []model.LinkInfo{phoneInfo(guidNew, "VID_2A70&PID_9024")},
			want:    map[model.LinkID]model.LinkID{guidPhone: guidNew},
		},
		{
			name:    "vid pid mismatch is not adopted",
			sources: []model.SourceConfig{src(guidPhone, rndisComponent, "VID_2A70&PID_9024")},
			infos:   []model.LinkInfo{phoneInfo(guidNew, "VID_04E8&PID_6863")},
			want:    map[model.LinkID]model.LinkID{},
		},
		{
			name:    "vid pid missing on the adapter still matches",
			sources: []model.SourceConfig{src(guidPhone, rndisComponent, "VID_2A70&PID_9024")},
			infos:   []model.LinkInfo{phoneInfo(guidNew, "")},
			want:    map[model.LinkID]model.LinkID{guidPhone: guidNew},
		},
		{
			name:    "vid pid missing in the config still matches",
			sources: []model.SourceConfig{src(guidPhone, rndisComponent, "")},
			infos:   []model.LinkInfo{phoneInfo(guidNew, "VID_2A70&PID_9024")},
			want:    map[model.LinkID]model.LinkID{guidPhone: guidNew},
		},
		{
			name:    "two matching adapters are ambiguous",
			sources: []model.SourceConfig{src(guidPhone, rndisComponent, "")},
			infos:   []model.LinkInfo{phoneInfo(guidNew, "VID_2A70&PID_9024"), phoneInfo(guidNew2, "VID_2A70&PID_F00E")},
			want:    map[model.LinkID]model.LinkID{},
		},
		{
			name: "adapter owned by another source is not a candidate",
			sources: []model.SourceConfig{
				src(guidPhone, rndisComponent, "VID_2A70&PID_9024"),
				src(guidNew, rndisComponent, "VID_2A70&PID_9024"),
			},
			infos: []model.LinkInfo{phoneInfo(guidNew, "VID_2A70&PID_9024")},
			want:  map[model.LinkID]model.LinkID{},
		},
		{
			name:    "empty configured component id never matches",
			sources: []model.SourceConfig{src(guidPhone, "", "")},
			infos:   []model.LinkInfo{{ID: guidNew}},
			want:    map[model.LinkID]model.LinkID{},
		},
		{
			name:    "different component id is not adopted",
			sources: []model.SourceConfig{src(guidPhone, rndisComponent, "")},
			infos:   []model.LinkInfo{ethInfo()},
			want:    map[model.LinkID]model.LinkID{},
		},
		{
			name: "two missing sources claiming one adapter are ambiguous",
			sources: []model.SourceConfig{
				src(guidPhone, rndisComponent, ""),
				src(guidPhone2, rndisComponent, ""),
			},
			infos: []model.LinkInfo{phoneInfo(guidNew, "VID_2A70&PID_9024")},
			want:  map[model.LinkID]model.LinkID{},
		},
		{
			name: "two missing sources each with their own adapter",
			sources: []model.SourceConfig{
				src(guidPhone, rndisComponent, "VID_2A70&PID_9024"),
				src(guidPhone2, rndisComponent, "VID_04E8&PID_6863"),
			},
			infos: []model.LinkInfo{phoneInfo(guidNew, "VID_04E8&PID_6863"), phoneInfo(guidNew2, "VID_2A70&PID_9024")},
			want:  map[model.LinkID]model.LinkID{guidPhone: guidNew2, guidPhone2: guidNew},
		},
		{
			// Spec 6.12 names the description as part of the fingerprint:
			// it settles a tie between adapters equal by component ID.
			name:    "description breaks a tie",
			sources: []model.SourceConfig{srcDesc(guidPhone, rndisComponent, "", "Remote NDIS based Internet Sharing Device")},
			infos: []model.LinkInfo{
				withDesc(phoneInfo(guidNew, "VID_2A70&PID_9024"), "Remote NDIS Compatible Device"),
				withDesc(phoneInfo(guidNew2, "VID_04E8&PID_6863"), "Remote NDIS based Internet Sharing Device #2"),
			},
			want: map[model.LinkID]model.LinkID{guidPhone: guidNew2},
		},
		{
			name:    "description tie-break ignores case and the instance suffix only",
			sources: []model.SourceConfig{srcDesc(guidPhone, rndisComponent, "", "Remote NDIS Compatible Device")},
			infos: []model.LinkInfo{
				withDesc(phoneInfo(guidNew, ""), "REMOTE NDIS COMPATIBLE DEVICE #3"),
				withDesc(phoneInfo(guidNew2, ""), "Remote NDIS Compatible Device v2"),
			},
			want: map[model.LinkID]model.LinkID{guidPhone: guidNew},
		},
		{
			name:    "equal descriptions stay ambiguous",
			sources: []model.SourceConfig{srcDesc(guidPhone, rndisComponent, "", "Remote NDIS Compatible Device")},
			infos: []model.LinkInfo{
				withDesc(phoneInfo(guidNew, ""), "Remote NDIS Compatible Device"),
				withDesc(phoneInfo(guidNew2, ""), "Remote NDIS Compatible Device #2"),
			},
			want: map[model.LinkID]model.LinkID{},
		},
		{
			name:    "single match is adopted even when the description changed",
			sources: []model.SourceConfig{srcDesc(guidPhone, rndisComponent, "VID_2A70&PID_9024", "Remote NDIS Compatible Device")},
			infos:   []model.LinkInfo{withDesc(phoneInfo(guidNew, "VID_2A70&PID_9024"), "Remote NDIS Compatible Device #2")},
			want:    map[model.LinkID]model.LinkID{guidPhone: guidNew},
		},
		{
			name: "found source is not also adopted",
			sources: []model.SourceConfig{
				src(guidEth, `PCI\VEN_8086&DEV_15BC`, ""),
			},
			infos: []model.LinkInfo{ethInfo(), {ID: guidNew, Fingerprint: model.Fingerprint{ComponentID: `PCI\VEN_8086&DEV_15BC`}}},
			want:  map[model.LinkID]model.LinkID{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			found, adopted := Resolve(tt.sources, tt.infos)
			checkAdopted(t, found, adopted, tt.want)
		})
		// A Resolver gives the same answer when every adapter is new: it
		// started with nothing listed and the adapters appeared after its
		// start window.
		t.Run(tt.name+" (Resolver)", func(t *testing.T) {
			var r Resolver
			r.Resolve(t0, tt.sources, nil)
			found, adopted := r.Resolve(t0.Add(StartWindow+time.Minute), tt.sources, tt.infos)
			checkAdopted(t, found, adopted, tt.want)
		})
	}
}

func checkAdopted(t *testing.T, found, adopted map[model.LinkID]model.LinkInfo, want map[model.LinkID]model.LinkID) {
	t.Helper()
	if len(adopted) != len(want) {
		t.Fatalf("adopted = %v, want %v", adopted, want)
	}
	for cfg, wantID := range want {
		got, ok := adopted[cfg]
		if !ok || got.ID != wantID {
			t.Errorf("adopted[%s] = %v (ok=%v), want adapter %s", cfg, got.ID, ok, wantID)
		}
		if _, dup := found[cfg]; dup {
			t.Errorf("source %s is both found and adopted", cfg)
		}
	}
}

// t0 is the time of a Resolver's first listing in the tests.
var t0 = time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)

// listing is one adapter listing handed to a Resolver, at t0+at.
type listing struct {
	at    time.Duration
	infos []model.LinkInfo
}

func TestResolverAdoption(t *testing.T) {
	const w = StartWindow
	ethSrc := src(guidEth, `PCI\VEN_8086&DEV_15BC`, "")
	phoneSrc := src(guidPhone, rndisComponent, "VID_2A70&PID_9024")
	phone := func(id model.LinkID) model.LinkInfo { return phoneInfo(id, "VID_2A70&PID_9024") }
	tests := []struct {
		name     string
		sources  []model.SourceConfig
		listings []listing
		// want is the adoption on the last listing: configured GUID -> adapter GUID.
		want map[model.LinkID]model.LinkID
		// wantFound, when set, is the set of sources found on the last listing.
		wantFound []model.LinkID
	}{
		{
			// Two identical dongles: A is a source, B is plugged in and not
			// selected. A is unplugged (or disabled, or its driver restarts):
			// B existed alongside A, so it cannot be A coming back.
			name:    "adapter listed together with the source is not adopted",
			sources: []model.SourceConfig{ethSrc, dongleSrc(guidDongleA)},
			listings: []listing{
				{0, []model.LinkInfo{ethInfo(), dongleInfo(guidDongleA)}},
				{w + time.Minute, []model.LinkInfo{ethInfo(), dongleInfo(guidDongleA), dongleInfo(guidDongleB)}},
				{w + 2*time.Minute, []model.LinkInfo{ethInfo(), dongleInfo(guidDongleB)}},
			},
			want:      map[model.LinkID]model.LinkID{},
			wantFound: []model.LinkID{guidEth},
		},
		{
			// Both dongles vanish (resume, driver restart) and B is
			// re-enumerated first.
			name:    "adapter listed together with the source earlier in the run is not adopted",
			sources: []model.SourceConfig{dongleSrc(guidDongleA)},
			listings: []listing{
				{0, []model.LinkInfo{ethInfo(), dongleInfo(guidDongleA)}},
				{w + time.Minute, []model.LinkInfo{ethInfo(), dongleInfo(guidDongleA), dongleInfo(guidDongleB)}},
				{w + 2*time.Minute, []model.LinkInfo{ethInfo()}},
				{w + 3*time.Minute, []model.LinkInfo{ethInfo(), dongleInfo(guidDongleB)}},
			},
			want: map[model.LinkID]model.LinkID{},
		},
		{
			name:    "adapter that appeared after the source left is adopted",
			sources: []model.SourceConfig{ethSrc, phoneSrc},
			listings: []listing{
				{0, []model.LinkInfo{ethInfo(), phone(guidPhone)}},
				{w + time.Minute, []model.LinkInfo{ethInfo()}},
				{w + 2*time.Minute, []model.LinkInfo{ethInfo(), phone(guidNew)}},
			},
			want:      map[model.LinkID]model.LinkID{guidPhone: guidNew},
			wantFound: []model.LinkID{guidEth},
		},
		{
			name:    "re-plug between two listings is adopted",
			sources: []model.SourceConfig{ethSrc, phoneSrc},
			listings: []listing{
				{0, []model.LinkInfo{ethInfo(), phone(guidPhone)}},
				{w + time.Minute, []model.LinkInfo{ethInfo(), phone(guidNew)}},
			},
			want: map[model.LinkID]model.LinkID{guidPhone: guidNew},
		},
		{
			// The source dongle A is replugged into another port and gets a
			// new GUID; dongle B, which existed alongside A, does not compete.
			name:    "re-plugged source is adopted beside an identical adapter that is not new",
			sources: []model.SourceConfig{dongleSrc(guidDongleA)},
			listings: []listing{
				{0, []model.LinkInfo{dongleInfo(guidDongleA)}},
				{w + time.Minute, []model.LinkInfo{dongleInfo(guidDongleA), dongleInfo(guidDongleB)}},
				{w + 2*time.Minute, []model.LinkInfo{dongleInfo(guidDongleB), dongleInfo(guidNew)}},
			},
			want: map[model.LinkID]model.LinkID{guidDongleA: guidNew},
		},
		{
			// The service starts while the source is absent: an adapter
			// that is already there may be one the user never chose.
			name:    "adapter present at start is not adopted",
			sources: []model.SourceConfig{ethSrc, phoneSrc},
			listings: []listing{
				{0, []model.LinkInfo{ethInfo(), phone(guidNew)}},
				{w + time.Minute, []model.LinkInfo{ethInfo(), phone(guidNew)}},
			},
			want: map[model.LinkID]model.LinkID{},
		},
		{
			name:    "adapter that appeared within the start window is not adopted",
			sources: []model.SourceConfig{ethSrc, phoneSrc},
			listings: []listing{
				{0, []model.LinkInfo{ethInfo()}},
				{5 * time.Second, []model.LinkInfo{ethInfo(), phone(guidNew)}},
				{w + time.Minute, []model.LinkInfo{ethInfo(), phone(guidNew)}},
			},
			want: map[model.LinkID]model.LinkID{},
		},
		{
			// At boot the identical dongle B enumerates first and the source
			// A a little later: A is found by its GUID, B is never adopted.
			name:    "slowly enumerating source is found by its GUID",
			sources: []model.SourceConfig{dongleSrc(guidDongleA)},
			listings: []listing{
				{0, []model.LinkInfo{ethInfo()}},
				{2 * time.Second, []model.LinkInfo{ethInfo(), dongleInfo(guidDongleB)}},
				{10 * time.Second, []model.LinkInfo{ethInfo(), dongleInfo(guidDongleB), dongleInfo(guidDongleA)}},
			},
			want:      map[model.LinkID]model.LinkID{},
			wantFound: []model.LinkID{guidDongleA},
		},
		{
			name:    "adapter that appeared after the start window is adopted for a source never seen",
			sources: []model.SourceConfig{ethSrc, phoneSrc},
			listings: []listing{
				{0, []model.LinkInfo{ethInfo()}},
				{w + time.Minute, []model.LinkInfo{ethInfo(), phone(guidNew)}},
			},
			want: map[model.LinkID]model.LinkID{guidPhone: guidNew},
		},
		{
			name:    "adapter without a GUID is not adopted",
			sources: []model.SourceConfig{phoneSrc},
			listings: []listing{
				{0, nil},
				{w + time.Minute, []model.LinkInfo{phone("")}},
			},
			want: map[model.LinkID]model.LinkID{},
		},
		{
			name:    "source GUID is compared in canonical form",
			sources: []model.SourceConfig{dongleSrc("{6f1c2a9e-3b4d-4e8f-9a7b-1c2d3e4f5a6b}")},
			listings: []listing{
				{0, []model.LinkInfo{dongleInfo(guidDongleA)}},
				{w + time.Minute, []model.LinkInfo{dongleInfo(guidDongleA), dongleInfo(guidDongleB)}},
				{w + 2*time.Minute, []model.LinkInfo{dongleInfo(guidDongleB)}},
			},
			want: map[model.LinkID]model.LinkID{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r Resolver
			var found, adopted map[model.LinkID]model.LinkInfo
			for _, l := range tt.listings {
				found, adopted = r.Resolve(t0.Add(l.at), tt.sources, l.infos)
			}
			checkAdopted(t, found, adopted, tt.want)
			if tt.wantFound != nil {
				if len(found) != len(tt.wantFound) {
					t.Fatalf("found = %v, want %v", found, tt.wantFound)
				}
				for _, id := range tt.wantFound {
					if _, ok := found[id]; !ok {
						t.Errorf("found = %v, want %s in it", found, id)
					}
				}
			}
		})
	}
}
