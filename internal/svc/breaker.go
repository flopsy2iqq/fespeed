package svc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	crashWindow   = 5 * time.Minute
	crashesToTrip = 3
)

// breaker remembers unclean exits. A start after an unclean exit counts as a
// crash; three crashes within five minutes trip the breaker (spec 11).
type breaker struct {
	mu   sync.Mutex
	path string
}

type breakerState struct {
	Running bool    `json:"running"`
	Crashes []int64 `json:"crashes"` // unix seconds
}

func newBreaker(path string) *breaker { return &breaker{path: path} }

// Start records a service start and reports whether the breaker is tripped.
func (b *breaker) Start(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.load()
	if st.Running {
		st.Crashes = append(st.Crashes, now.Unix())
	}
	cut := now.Add(-crashWindow).Unix()
	kept := st.Crashes[:0]
	for _, c := range st.Crashes {
		if c >= cut {
			kept = append(kept, c)
		}
	}
	st.Crashes = kept
	st.Running = true
	b.save(st)
	return len(st.Crashes) >= crashesToTrip
}

// CleanStop records an orderly stop and forgets earlier crashes.
func (b *breaker) CleanStop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.save(breakerState{})
}

func (b *breaker) load() breakerState {
	var st breakerState
	data, err := os.ReadFile(b.path)
	if err != nil {
		return st
	}
	if json.Unmarshal(data, &st) != nil {
		return breakerState{}
	}
	return st
}

func (b *breaker) save(st breakerState) {
	data, err := json.Marshal(st)
	if err != nil {
		return
	}
	tmp := b.path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(b.path), 0o755); err != nil {
		return
	}
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return
	}
	os.Rename(tmp, b.path)
}
