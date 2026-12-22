package balancer

import (
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// Bulk placement constants (spec 6.3).
const (
	defaultCapBps   = 20e6 // capacity assumed when the view carries none
	queueRTTMargin  = 30 * time.Millisecond
	boostRxShare    = 0.95 // rx >= 0.95 cap without a queue: the link is not at its limit yet
	boostFactor     = 1.25
	confirmRxShare  = 0.9 // rx >= 0.9 cap with a queue: the capacity is confirmed
	sensitiveShare  = 0.8 // S keeps 20 % headroom while it carries sensitive flows
	txLimitShare    = 0.9
	tieTolerance    = 0.05
	pendingWindow   = 3 * time.Second
	maxPendingFlows = 4096 // per link; older entries are dropped first
	exploreAfter    = 5    // free bulk choices a link may miss before it is explored

	lossPenaltyPerPct = 20 * time.Millisecond
	flapPenalty       = 100 * time.Millisecond // per Down transition in the last hour
	sMinMargin        = 15 * time.Millisecond
	sMarginShare      = 4 // a quarter of S's score
	sHoldTime         = 30 * time.Second
)

// score is the sensitive-link score: srtt + 2*jitter + 20 ms per loss percent
// + 100 ms per time the link went Down in the last hour.
func score(v LinkView) time.Duration {
	return v.SRTT + 2*v.Jitter + time.Duration(v.LossPct*float64(lossPenaltyPerPct)) +
		time.Duration(v.Flaps1h)*flapPenalty
}

// sMargin is how much better than S another link must score to replace it.
func sMargin(sScore time.Duration) time.Duration {
	return max(sMinMargin, sScore/sMarginShare)
}

func capRx(v LinkView) float64 {
	if v.CapRxBps > 0 {
		return v.CapRxBps
	}
	return defaultCapBps
}

// queued reports a bloated RTT: srtt above min_rtt + 30 ms.
func queued(v LinkView) bool { return v.SRTT > v.MinRTT+queueRTTMargin }

// effectiveCap is the receive capacity used for bulk placement: 1.25 cap when
// the link runs at its estimate without a queue, and 0.8 of that for S while
// it carries sensitive flows.
func effectiveCap(v LinkView, isS bool) float64 {
	c := capRx(v)
	if v.RxBps >= boostRxShare*c && v.SRTT < v.MinRTT+queueRTTMargin {
		c *= boostFactor
	}
	if isS && v.SensitiveFlows > 0 {
		c *= sensitiveShare
	}
	return c
}

// expected is E = max(capEff - rx - pending, capEff / (active + 1)). On a
// saturated link only the second term counts: its estimate is the peak of
// the last seconds, and on a link whose real rate swings (LTE) cap - rx is
// room that is not there. Counting it sent new downloads to a full phone
// while the cable next to it sat idle.
func expected(capEff, rx, pending float64, active int, saturated bool) float64 {
	share := capEff / float64(active+1)
	if saturated {
		return share
	}
	return max(capEff-rx-pending, share)
}

// confirmsCapacity reports a view that shows the link's real limit: rx at
// 0.9 cap or more while a queue builds up.
func confirmsCapacity(v LinkView) bool {
	return v.State == model.StateUp && v.CapRxBps > 0 && v.RxBps >= confirmRxShare*v.CapRxBps && queued(v)
}

// txSaturated reports a link whose upload is above 0.9 of its capacity.
func txSaturated(v LinkView) bool {
	return v.CapTxBps > 0 && v.TxBps > txLimitShare*v.CapTxBps
}

// rankItem is one bulk candidate with its expected rate.
type rankItem struct {
	link   *linkState
	e      float64
	cap    float64 // effective receive capacity
	active int     // active bulk flows plus flows assigned in the last 3 s
}

// better reports whether a beats b once their rates count as equal: the
// faster link first, so a busy fast link is not passed over for an idle slow
// one offering the same per-flow rate; then the primary source, then fewer
// active flows, then the lower link index. On a cold start every capacity
// is unconfirmed and equal (the floor), so the primary takes the first
// download instead of whichever source happens to be listed first.
func (a rankItem) better(b rankItem) bool {
	if a.cap != b.cap {
		return a.cap > b.cap
	}
	if pa, pb := a.link.view.Primary, b.link.view.Primary; pa != pb {
		return pa
	}
	if a.active != b.active {
		return a.active < b.active
	}
	return a.link.idx < b.link.idx
}

// bestIndex picks the best item: rates within 5 % of the highest are equal,
// then the higher effective capacity, then the primary source, then fewer
// active flows, then the lower link index.
func bestIndex(items []rankItem) int {
	top := items[0].e
	for _, it := range items[1:] {
		top = max(top, it.e)
	}
	best := -1
	for i, it := range items {
		if it.e < (1-tieTolerance)*top {
			continue
		}
		if best < 0 || it.better(items[best]) {
			best = i
		}
	}
	return best
}

// rankItems orders items best first by repeated bestIndex.
func rankItems(items []rankItem) []*linkState {
	rest := append([]rankItem(nil), items...)
	out := make([]*linkState, 0, len(items))
	for len(rest) > 0 {
		i := bestIndex(rest)
		out = append(out, rest[i].link)
		rest = append(rest[:i], rest[i+1:]...)
	}
	return out
}
