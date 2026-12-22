package health

import (
	"math"
	"sync"
	"time"
)

const (
	// minRTTWindow is how long a sample stays eligible for MinRTT.
	minRTTWindow = 5 * time.Minute
	// lossWindow is the number of most recent samples LossPct looks at.
	lossWindow = 60
	// minLosses is the loss count below which LossPct reports 0.
	minLosses = 2
	// maxMinSamples bounds the monotonic deque behind MinRTT.
	maxMinSamples = 1024
)

type timedRTT struct {
	at  time.Time
	rtt time.Duration
}

// RTTStats tracks one target class (Russian or foreign targets): a smoothed
// RTT, its jitter, the minimum over the last 5 minutes and the loss ratio over
// the last 60 samples. The zero value is ready to use.
type RTTStats struct {
	mu      sync.Mutex
	srtt    float64       // nanoseconds
	jitter  float64       // nanoseconds
	last    time.Duration // the newest answer
	answers int           // answered samples recorded by Add

	// mins is a monotonic deque (strictly increasing rtt from front to back)
	// of the samples that can still become the window minimum.
	mins []timedRTT

	// ring holds the last lossWindow outcomes; true means lost.
	ring   [lossWindow]bool
	ringN  int // filled entries, up to lossWindow
	ringAt int // next write position
	losses int // true entries in ring
}

// Add records an answered probe (late answers included) at time.Now(): srtt is
// an EWMA with gain 1/8, jitter an EWMA with gain 1/4 of |rtt - srtt|, and the
// sample takes part in the 5 minute minimum. The Machine records its samples at
// the round time instead.
func (r *RTTStats) Add(rtt time.Duration) { r.addAt(time.Now(), rtt) }

func (r *RTTStats) addAt(now time.Time, rtt time.Duration) {
	if rtt < 0 {
		rtt = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	x := float64(rtt)
	if r.answers == 0 {
		r.srtt = x
		r.jitter = 0
	} else {
		// RFC 6298 order: the deviation uses the previous srtt.
		r.jitter += (math.Abs(x-r.srtt) - r.jitter) / 4
		r.srtt += (x - r.srtt) / 8
	}
	r.last = rtt
	r.answers++

	for n := len(r.mins); n > 0 && r.mins[n-1].rtt >= rtt; n = len(r.mins) {
		r.mins = r.mins[:n-1]
	}
	r.mins = append(r.mins, timedRTT{at: now, rtt: rtt})
	if len(r.mins) > maxMinSamples {
		r.mins = r.mins[len(r.mins)-maxMinSamples:]
	}
	r.expireLocked(now)

	r.pushLocked(false)
}

// AddLoss records a probe that got no answer.
func (r *RTTStats) AddLoss() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pushLocked(true)
}

// expire drops minimum candidates older than the 5 minute window.
func (r *RTTStats) expire(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expireLocked(now)
}

func (r *RTTStats) expireLocked(now time.Time) {
	i := 0
	for i < len(r.mins) && now.Sub(r.mins[i].at) > minRTTWindow {
		i++
	}
	if i > 0 {
		r.mins = append(r.mins[:0], r.mins[i:]...)
	}
}

func (r *RTTStats) pushLocked(lost bool) {
	if r.ringN == lossWindow && r.ring[r.ringAt] {
		r.losses--
	}
	r.ring[r.ringAt] = lost
	if lost {
		r.losses++
	}
	r.ringAt = (r.ringAt + 1) % lossWindow
	if r.ringN < lossWindow {
		r.ringN++
	}
}

// SRTT returns the smoothed RTT, 0 before the first answer.
func (r *RTTStats) SRTT() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return time.Duration(math.Round(r.srtt))
}

// Jitter returns the smoothed mean deviation of the RTT.
func (r *RTTStats) Jitter() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return time.Duration(math.Round(r.jitter))
}

// Last returns the newest answered RTT as measured, 0 before the first
// answer; losses do not change it. Unlike SRTT it shows at once that a queue
// has drained.
func (r *RTTStats) Last() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last
}

// MinRTT returns the smallest RTT seen in the last 5 minutes, 0 when none.
func (r *RTTStats) MinRTT() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.mins) == 0 {
		return 0
	}
	return r.mins[0].rtt
}

// LossPct returns the percentage of lost probes among the last 60 samples
// (answers and losses), or 0 when fewer than 2 of them were lost.
func (r *RTTStats) LossPct() float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.losses < minLosses || r.ringN == 0 {
		return 0
	}
	return float64(r.losses) * 100 / float64(r.ringN)
}

// Samples returns the number of answered samples recorded so far (losses are
// not counted); SRTT and Jitter are meaningful once it is positive.
func (r *RTTStats) Samples() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.answers
}
