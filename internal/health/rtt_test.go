package health

import (
	"sync"
	"testing"
	"time"
)

func TestRTTStatsFirstSample(t *testing.T) {
	var r RTTStats
	r.Add(100 * time.Millisecond)
	if got := r.SRTT(); got != 100*time.Millisecond {
		t.Fatalf("SRTT = %v, want 100ms", got)
	}
	if got := r.Jitter(); got != 0 {
		t.Fatalf("Jitter = %v, want 0", got)
	}
	if got := r.MinRTT(); got != 100*time.Millisecond {
		t.Fatalf("MinRTT = %v, want 100ms", got)
	}
	if got := r.Samples(); got != 1 {
		t.Fatalf("Samples = %d, want 1", got)
	}
}

func TestRTTStatsEWMA(t *testing.T) {
	var r RTTStats
	r.Add(100 * time.Millisecond)
	r.Add(200 * time.Millisecond)
	// jitter = 0 + (|200-100| - 0)/4 = 25 ms; srtt = 100 + (200-100)/8 = 112.5 ms.
	if got, want := r.Jitter(), 25*time.Millisecond; got != want {
		t.Fatalf("Jitter = %v, want %v", got, want)
	}
	if got, want := r.SRTT(), 112500*time.Microsecond; got != want {
		t.Fatalf("SRTT = %v, want %v", got, want)
	}
	if got := r.MinRTT(); got != 100*time.Millisecond {
		t.Fatalf("MinRTT = %v, want 100ms", got)
	}
	// Third sample: jitter = 25 + (|50-112.5| - 25)/4 = 34.375 ms;
	// srtt = 112.5 + (50-112.5)/8 = 104.6875 ms.
	r.Add(50 * time.Millisecond)
	if got, want := r.Jitter(), 34375*time.Microsecond; got != want {
		t.Fatalf("Jitter = %v, want %v", got, want)
	}
	if got, want := r.SRTT(), 104687500*time.Nanosecond; got != want {
		t.Fatalf("SRTT = %v, want %v", got, want)
	}
	if got := r.MinRTT(); got != 50*time.Millisecond {
		t.Fatalf("MinRTT = %v, want 50ms", got)
	}
}

// TestRTTStatsLast: Last is the newest answer as it came, unlike the
// smoothed SRTT that lags behind a queue that has drained; losses leave it.
func TestRTTStatsLast(t *testing.T) {
	var r RTTStats
	for i := 0; i < 5; i++ {
		r.Add(200 * time.Millisecond)
	}
	r.Add(40 * time.Millisecond)
	if got := r.Last(); got != 40*time.Millisecond {
		t.Fatalf("Last = %v, want 40ms", got)
	}
	if r.SRTT() <= 100*time.Millisecond {
		t.Fatalf("SRTT = %v, want it still above 100ms", r.SRTT())
	}
	r.AddLoss()
	if got := r.Last(); got != 40*time.Millisecond {
		t.Fatalf("Last after a loss = %v, want 40ms", got)
	}
}

func TestRTTStatsEmpty(t *testing.T) {
	var r RTTStats
	if r.SRTT() != 0 || r.Jitter() != 0 || r.MinRTT() != 0 || r.Last() != 0 || r.LossPct() != 0 || r.Samples() != 0 {
		t.Fatalf("zero RTTStats must report zeros")
	}
}

func TestRTTStatsMinOverFiveMinutes(t *testing.T) {
	var r RTTStats
	t0 := time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)
	r.addAt(t0, 50*time.Millisecond)
	r.addAt(t0.Add(time.Minute), 100*time.Millisecond)
	r.addAt(t0.Add(2*time.Minute), 150*time.Millisecond)
	if got := r.MinRTT(); got != 50*time.Millisecond {
		t.Fatalf("MinRTT = %v, want 50ms", got)
	}
	// The 50 ms sample leaves the 5 minute window.
	r.addAt(t0.Add(5*time.Minute+time.Second), 120*time.Millisecond)
	if got := r.MinRTT(); got != 100*time.Millisecond {
		t.Fatalf("MinRTT = %v, want 100ms", got)
	}
	// Expiry without new samples drops everything older than 5 minutes.
	r.expire(t0.Add(7*time.Minute + 30*time.Second))
	if got := r.MinRTT(); got != 120*time.Millisecond {
		t.Fatalf("MinRTT after expire = %v, want 120ms", got)
	}
	r.expire(t0.Add(11 * time.Minute))
	if got := r.MinRTT(); got != 0 {
		t.Fatalf("MinRTT with empty window = %v, want 0", got)
	}
}

func TestRTTStatsLossPct(t *testing.T) {
	tests := []struct {
		name    string
		answers int
		losses  int
		want    float64
	}{
		{"no samples", 0, 0, 0},
		{"one loss is ignored", 9, 1, 0},
		{"two losses of ten", 8, 2, 20},
		{"all lost", 0, 5, 100},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var r RTTStats
			for i := 0; i < tc.answers; i++ {
				r.Add(10 * time.Millisecond)
			}
			for i := 0; i < tc.losses; i++ {
				r.AddLoss()
			}
			if got := r.LossPct(); got != tc.want {
				t.Fatalf("LossPct = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRTTStatsLossWindowIs60Samples(t *testing.T) {
	var r RTTStats
	for i := 0; i < 3; i++ {
		r.AddLoss()
	}
	for i := 0; i < 57; i++ {
		r.Add(10 * time.Millisecond)
	}
	if got := r.LossPct(); got != 5 {
		t.Fatalf("LossPct = %v, want 5", got)
	}
	// Two more answers push two of the three losses out of the window.
	r.Add(10 * time.Millisecond)
	r.Add(10 * time.Millisecond)
	if got := r.LossPct(); got != 0 {
		t.Fatalf("LossPct with one loss in window = %v, want 0", got)
	}
	if got := r.Samples(); got != 59 {
		t.Fatalf("Samples = %d, want 59 answered samples", got)
	}
}

func TestRTTStatsConcurrent(t *testing.T) {
	var r RTTStats
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				r.Add(time.Duration(10+i%5) * time.Millisecond)
				r.AddLoss()
				_ = r.SRTT() + r.Jitter() + r.MinRTT()
				_ = r.LossPct()
			}
		}()
	}
	wg.Wait()
	if got := r.Samples(); got != 4000 {
		t.Fatalf("Samples = %d, want 4000", got)
	}
}
