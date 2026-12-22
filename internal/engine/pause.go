package engine

import (
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// Pause timing (spec 7).
const (
	// resumeHold is how long an automatic pause reason must stay clear before
	// interception comes back; for all-down it is how long a source must be Up.
	resumeHold = 5 * time.Second
	// allDownAfter is how long every source may be without Up or Limited
	// before interception pauses with all-down.
	allDownAfter = 10 * time.Second
	// loopHold is how long the loop pause lasts after the last loop packet.
	loopHold = 30 * time.Second

	// errorMemory: a failure this long after the end of the previous wait
	// starts the backoff over, and so does a failure after a run of at least
	// errorStable.
	errorMemory = 5 * time.Minute
	errorStable = time.Minute
)

// heldReasons are the automatic pause reasons that must stay clear for
// resumeHold before interception resumes, in priority order.
var heldReasons = [...]model.PauseReason{model.PauseForwarding, model.PauseLoop, model.PauseOtherVPN}

// failKind says how costly a failure of interception is to repeat.
type failKind int

const (
	// failQuick: the start ended before the adapter was touched.
	failQuick failKind = iota
	// failRunning: a running interception broke.
	failRunning
	// failAdapter: the start failed at the adapter or after it, so every
	// attempt makes Plug and Play create and remove a device.
	failAdapter
	// failDriver: Windows has no usable Wintun driver (tun.ErrDriverBroken).
	failDriver
)

// driverAttempts is how many failDriver failures in a row end the retries.
const driverAttempts = 3

// backoffOf returns the first and the longest wait after a failure of kind;
// the wait doubles in between while failures keep coming.
func backoffOf(kind failKind) (first, longest time.Duration) {
	switch kind {
	case failQuick:
		return 5 * time.Second, time.Minute
	case failRunning:
		return 5 * time.Second, 30 * time.Minute
	}
	return time.Minute, 30 * time.Minute
}

// pauseInputs is everything the pause decision depends on, gathered by the
// engine loop.
type pauseInputs struct {
	now    time.Time
	active bool // interception is running right now
	power  bool // config power: interception wanted
	force  model.PauseReason
	// enabled is the number of enabled sources in the config.
	enabled int
	// forwarding: an enabled present source has Forwarding or WeakHostSend.
	forwarding    bool
	forwardingWho string
	// loopUntil: the loop pause lasts until this time (the last loop packet
	// plus loopHold); zero when no loop packet was seen.
	loopUntil time.Time
	// otherVPN: another interface owns the default path.
	otherVPN    bool
	otherVPNWho string
	// Health of the enabled sources.
	anyUp, anyLimited, anyProbing bool
}

type sighting struct {
	at     time.Time
	detail string
}

// pauser decides whether interception may run (spec 7). It keeps the timers
// behind the hysteresis of the automatic pauses; it is used by the engine loop
// only and is not safe for concurrent use.
type pauser struct {
	// reason and detail are the pause shown while interception is not
	// active, as last recorded by set.
	reason model.PauseReason
	detail string

	seen            map[model.PauseReason]sighting
	noneUsableSince time.Time // since when no source is Up or Limited
	upSince         time.Time // since when some source is Up

	errUntil    time.Time
	errDetail   string
	backoff     time.Duration
	lastFail    time.Time
	activeSince time.Time
	driverFails int // failDriver failures in a row
}

func newPauser() *pauser {
	return &pauser{seen: make(map[model.PauseReason]sighting)}
}

// decide returns the reason interception must not run, or PauseNone when it
// should run. Priority (spec 7): off > crash-loop > no-sources > driver-broken
// > forwarding > loop > other-vpn > all-down > starting, then a pending retry
// after an error.
// Forwarding, loop and other-vpn hold for resumeHold after they clear; all-down
// pauses a running interception after allDownAfter without a usable source and
// resumes only once a source has been Up for resumeHold.
func (p *pauser) decide(in pauseInputs) (model.PauseReason, string) {
	now := in.now
	usable := in.anyUp || in.anyLimited
	switch {
	case usable:
		p.noneUsableSince = time.Time{}
	case p.noneUsableSince.IsZero():
		p.noneUsableSince = now
	}
	switch {
	case !in.anyUp:
		p.upSince = time.Time{}
	case p.upSince.IsZero():
		p.upSince = now
	}
	p.observe(model.PauseForwarding, in.forwarding, in.forwardingWho, now)
	if !in.loopUntil.IsZero() {
		// The loop reason clears at loopUntil, even when nobody looked then.
		at := in.loopUntil
		if at.After(now) {
			at = now
		}
		if s, ok := p.seen[model.PauseLoop]; !ok || at.After(s.at) {
			p.seen[model.PauseLoop] = sighting{at: at}
		}
	}
	p.observe(model.PauseOtherVPN, in.otherVPN, in.otherVPNWho, now)

	switch {
	case !in.power:
		return model.PauseOff, ""
	case in.force != model.PauseNone:
		return in.force, ""
	case in.enabled == 0:
		return model.PauseNoSources, ""
	case p.driverFails >= driverAttempts:
		return model.PauseDriver, ""
	}
	for _, r := range heldReasons {
		if s, ok := p.seen[r]; ok && now.Sub(s.at) < resumeHold {
			return r, s.detail
		}
	}
	downLong := !usable && now.Sub(p.noneUsableSince) >= allDownAfter
	if in.active {
		if downLong {
			return model.PauseAllDown, ""
		}
		return model.PauseNone, ""
	}
	if p.reason == model.PauseAllDown {
		if !in.anyUp || now.Sub(p.upSince) < resumeHold {
			return model.PauseAllDown, ""
		}
	} else if downLong && !in.anyProbing {
		return model.PauseAllDown, ""
	}
	if !usable {
		return model.PauseStarting, ""
	}
	if now.Before(p.errUntil) {
		return model.PauseError, p.errDetail
	}
	return model.PauseNone, ""
}

func (p *pauser) observe(r model.PauseReason, on bool, detail string, now time.Time) {
	if on {
		p.seen[r] = sighting{at: now, detail: detail}
	}
}

// set records the pause in effect (PauseNone while interception runs).
func (p *pauser) set(r model.PauseReason, detail string) {
	p.reason, p.detail = r, detail
}

// started records that interception came up at now.
func (p *pauser) started(now time.Time) {
	p.activeSince = now
	p.errUntil, p.errDetail = time.Time{}, ""
	p.driverFails = 0
}

// fail records a failed start (or a failure of a running interception) and
// schedules the retry (backoffOf). After driverAttempts failures in a row for
// want of a usable driver there is no retry until clearError: Windows gives
// the same answer every time, and every attempt installs the driver package
// and creates a device again.
func (p *pauser) fail(now time.Time, kind failKind, err error) {
	first, longest := backoffOf(kind)
	stable := !p.activeSince.IsZero() && now.Sub(p.activeSince) >= errorStable
	if p.lastFail.IsZero() || now.Sub(p.lastFail) > p.backoff+errorMemory || stable {
		p.backoff = 0
	}
	p.backoff = min(max(2*p.backoff, first), longest)
	if kind == failDriver {
		p.driverFails++
	} else {
		p.driverFails = 0
	}
	p.activeSince = time.Time{}
	p.lastFail = now
	p.errUntil = now.Add(p.backoff)
	p.errDetail = err.Error()
}

// clearError forgets a pending retry and a broken driver, for example when
// the user switches interception on again.
func (p *pauser) clearError() {
	p.errUntil, p.errDetail = time.Time{}, ""
	p.backoff, p.lastFail = 0, time.Time{}
	p.driverFails = 0
}
