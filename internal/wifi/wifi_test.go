package wifi

import (
	"reflect"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

func TestMergeNetworks(t *testing.T) {
	tests := []struct {
		name string
		in   []model.WifiNetwork
		want []model.WifiNetwork
	}{
		{
			name: "empty",
			in:   nil,
			want: []model.WifiNetwork{},
		},
		{
			name: "hidden network without ssid is dropped",
			in:   []model.WifiNetwork{{SSID: "", SignalPct: 90}},
			want: []model.WifiNetwork{},
		},
		{
			name: "same ssid keeps best signal and the profile",
			in: []model.WifiNetwork{
				{SSID: "Home", SignalPct: 40, Secure: true},
				{SSID: "Home", SignalPct: 75, Secure: true, HasProfile: true, ProfileName: "Home"},
				{SSID: "Home", SignalPct: 60, Secure: true},
			},
			want: []model.WifiNetwork{{SSID: "Home", SignalPct: 75, Secure: true, HasProfile: true, ProfileName: "Home"}},
		},
		{
			name: "profile kept from a weaker entry",
			in: []model.WifiNetwork{
				{SSID: "Cafe", SignalPct: 80},
				{SSID: "Cafe", SignalPct: 30, HasProfile: true, ProfileName: "Cafe-profile"},
			},
			want: []model.WifiNetwork{{SSID: "Cafe", SignalPct: 80, HasProfile: true, ProfileName: "Cafe-profile"}},
		},
		{
			name: "connected entry's profile wins",
			in: []model.WifiNetwork{
				{SSID: "Office", SignalPct: 90, HasProfile: true, ProfileName: "Office-old"},
				{SSID: "Office", SignalPct: 50, HasProfile: true, ProfileName: "Office", Connected: true},
			},
			want: []model.WifiNetwork{{SSID: "Office", SignalPct: 90, HasProfile: true, ProfileName: "Office", Connected: true}},
		},
		{
			name: "secure if any entry is secure",
			in: []model.WifiNetwork{
				{SSID: "Mixed", SignalPct: 50},
				{SSID: "Mixed", SignalPct: 20, Secure: true},
			},
			want: []model.WifiNetwork{{SSID: "Mixed", SignalPct: 50, Secure: true}},
		},
		{
			name: "ssid is case sensitive",
			in: []model.WifiNetwork{
				{SSID: "net", SignalPct: 10},
				{SSID: "NET", SignalPct: 20},
			},
			want: []model.WifiNetwork{
				{SSID: "NET", SignalPct: 20},
				{SSID: "net", SignalPct: 10},
			},
		},
		{
			name: "connected first, then signal, then name",
			in: []model.WifiNetwork{
				{SSID: "b", SignalPct: 50},
				{SSID: "a", SignalPct: 50},
				{SSID: "strong", SignalPct: 99},
				{SSID: "mine", SignalPct: 10, Connected: true, HasProfile: true, ProfileName: "mine"},
			},
			want: []model.WifiNetwork{
				{SSID: "mine", SignalPct: 10, Connected: true, HasProfile: true, ProfileName: "mine"},
				{SSID: "strong", SignalPct: 99},
				{SSID: "a", SignalPct: 50},
				{SSID: "b", SignalPct: 50},
			},
		},
		{
			name: "signal clamped to 0..100",
			in: []model.WifiNetwork{
				{SSID: "x", SignalPct: 140},
				{SSID: "y", SignalPct: -5},
			},
			want: []model.WifiNetwork{
				{SSID: "x", SignalPct: 100},
				{SSID: "y", SignalPct: 0},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mergeNetworks(tt.in)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("mergeNetworks() =\n %+v\nwant\n %+v", got, tt.want)
			}
		})
	}
}

func TestSSIDString(t *testing.T) {
	tests := []struct {
		name string
		b    []byte
		n    uint32
		want string
	}{
		{"ascii", []byte("Home"), 4, "Home"},
		{"length shorter than buffer", []byte("Home\x00\x00garbage"), 4, "Home"},
		{"utf8 russian", []byte("Дом"), uint32(len("Дом")), "Дом"},
		{"length over 32 is clamped", make32('a'), 99, string(make32('a'))},
		{"invalid utf8 replaced", []byte{'a', 0xff, 'b'}, 3, "a�b"},
		{"zero length", []byte("x"), 0, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf [32]byte
			copy(buf[:], tt.b)
			if got := ssidString(tt.n, buf); got != tt.want {
				t.Errorf("ssidString(%d) = %q, want %q", tt.n, got, tt.want)
			}
		})
	}
}

func make32(c byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = c
	}
	return b
}

func TestErrNoWLANIsRussian(t *testing.T) {
	if ErrNoWLAN == nil || ErrNoWLAN.Error() == "" {
		t.Fatal("ErrNoWLAN must be a non-empty error")
	}
	cyr := false
	for _, c := range ErrNoWLAN.Error() {
		if c >= 'а' && c <= 'я' {
			cyr = true
		}
	}
	if !cyr {
		t.Errorf("ErrNoWLAN %q is not Russian", ErrNoWLAN)
	}
}

func TestScanTracker(t *testing.T) {
	var s scanTracker
	t0 := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	const id = "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}"
	if !s.stale(id, t0) {
		t.Fatal("never scanned: want stale")
	}
	s.mark(id, t0)
	if s.stale(id, t0.Add(9*time.Second)) {
		t.Fatal("scanned 9 s ago: want fresh")
	}
	if !s.stale(id, t0.Add(10*time.Second+time.Millisecond)) {
		t.Fatal("scanned over 10 s ago: want stale")
	}
	if !s.stale("{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}", t0) {
		t.Fatal("other interface: want stale")
	}
}
