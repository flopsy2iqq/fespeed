package svc

import (
	"path/filepath"
	"testing"
	"time"
)

func TestBreakerTripsAfterThreeCrashes(t *testing.T) {
	b := newBreaker(filepath.Join(t.TempDir(), "crashes.json"))
	now := time.Unix(1_800_000_000, 0)

	if b.Start(now) {
		t.Fatal("first start must not trip")
	}
	// Three starts without a clean stop in between: crashes at +1, +2, +3 min.
	for i := 1; i <= 2; i++ {
		if b.Start(now.Add(time.Duration(i) * time.Minute)) {
			t.Fatalf("tripped after %d crashes", i)
		}
	}
	if !b.Start(now.Add(3 * time.Minute)) {
		t.Fatal("expected trip after three crashes within five minutes")
	}
}

func TestBreakerForgetsOldCrashesAndCleanStops(t *testing.T) {
	b := newBreaker(filepath.Join(t.TempDir(), "crashes.json"))
	now := time.Unix(1_800_000_000, 0)
	b.Start(now)
	b.Start(now.Add(1 * time.Minute)) // crash 1
	b.Start(now.Add(2 * time.Minute)) // crash 2
	// Crash 3 happens ten minutes later: the first two have expired.
	if b.Start(now.Add(12 * time.Minute)) {
		t.Fatal("old crashes must expire")
	}
	b.CleanStop()
	b.Start(now.Add(13 * time.Minute))
	if b.Start(now.Add(14*time.Minute)) || b.Start(now.Add(15*time.Minute)) {
		t.Fatal("clean stop must reset the crash count")
	}
}
