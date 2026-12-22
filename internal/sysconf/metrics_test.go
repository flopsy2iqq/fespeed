package sysconf

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRestoreFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "restore.json")
	in := []metricEntry{
		{LUID: luidEth, GUID: "{1A2B3C4D-0E5A-4F1C-9D0B-5B1A2C3D4E5F}", Metric: 25, Automatic: true},
		{LUID: luidMobile, GUID: "{11111111-2222-3333-4444-555555555555}", Metric: 50, Automatic: false},
	}
	if err := writeRestore(path, in); err != nil {
		t.Fatalf("writeRestore: %v", err)
	}
	out, exists, err := readRestore(path)
	if err != nil || !exists {
		t.Fatalf("readRestore = (_, %v, %v), want exists and no error", exists, err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", out, in)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "restore.json" {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("directory holds %v, want only restore.json (temp file left behind?)", names)
	}
}

func TestReadRestoreMissing(t *testing.T) {
	out, exists, err := readRestore(filepath.Join(t.TempDir(), "restore.json"))
	if err != nil || exists || out != nil {
		t.Fatalf("readRestore(missing) = (%v, %v, %v), want (nil, false, nil)", out, exists, err)
	}
}

func TestReadRestoreRejectsBadFiles(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"not json", "this is not json"},
		{"wrong version", `{"version":2,"interfaces":[]}`},
		{"missing version", `{"interfaces":[]}`},
		{"too large", `{"version":1,"interfaces":[],"pad":"` + strings.Repeat("x", maxRestoreSize) + `"}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "restore.json")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, exists, err := readRestore(path); err == nil {
				t.Fatalf("readRestore accepted %s (exists=%v)", tc.name, exists)
			}
		})
	}
}

func TestReadRestoreRejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "restore.json")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readRestore(path); err == nil {
		t.Fatal("readRestore accepted a directory")
	}
}

func TestMetricEntryValid(t *testing.T) {
	const g = "{1A2B3C4D-0E5A-4F1C-9D0B-5B1A2C3D4E5F}"
	tests := []struct {
		e    metricEntry
		want bool
	}{
		{metricEntry{LUID: luidEth, GUID: g, Metric: 1}, true},
		{metricEntry{LUID: luidEth, GUID: g, Metric: 9999}, true},
		{metricEntry{LUID: luidEth, GUID: g, Metric: 0}, false},
		{metricEntry{LUID: luidEth, GUID: g, Metric: 10000}, false},
		{metricEntry{LUID: luidEth, GUID: g, Metric: 0, Automatic: true}, true},
		{metricEntry{LUID: luidEth, GUID: g, Metric: 70000, Automatic: true}, true},
		{metricEntry{LUID: 0, GUID: g, Metric: 25}, false},
		{metricEntry{LUID: luidEth, Metric: 25, GUID: "not-a-guid"}, false},
		{metricEntry{LUID: luidEth, Metric: 25, GUID: "{1a2b3c4d-0e5a-4f1c-9d0b-5b1a2c3d4e5f}"}, true},
		// Spec 11: only known GUIDs are accepted, so an entry without one
		// (FixMetrics always writes it) cannot be tied to an adapter.
		{metricEntry{LUID: luidEth, Metric: 25}, false},
		{metricEntry{LUID: luidEth, Metric: 0, Automatic: true}, false},
	}
	for _, tc := range tests {
		if got := tc.e.valid(); got != tc.want {
			t.Errorf("%+v.valid() = %v, want %v", tc.e, got, tc.want)
		}
	}
}

func TestSharesMetric(t *testing.T) {
	tests := []struct {
		in   []uint32
		want bool
	}{
		{nil, false},
		{[]uint32{25}, false},
		{[]uint32{25, 35}, false},
		{[]uint32{25, 35, 25}, true},
		{[]uint32{10, 10}, true},
	}
	for _, tc := range tests {
		if got := sharesMetric(tc.in); got != tc.want {
			t.Errorf("sharesMetric(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}
