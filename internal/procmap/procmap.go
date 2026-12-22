// Package procmap finds the process that owns a local TCP or UDP port, for
// the per-application lists (spec 6.1, phase 3).
package procmap

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// refreshInterval is how long a cache hit may be served without reading the
// socket tables again.
const refreshInterval = time.Second

// portTables maps local ports to owning PIDs, per protocol.
type portTables struct {
	tcp, udp map[uint16]uint32
}

// Map resolves local ports to processes. It is safe for concurrent use.
type Map struct {
	load    func() (portTables, error)
	exeName func(pid uint32) (string, error)
	now     func() time.Time

	// reads counts table reads started; Lookup reads it before taking mu.
	reads atomic.Uint64

	mu         sync.Mutex
	tables     portTables
	loaded     bool
	loadFailed bool // the last read failed
	refreshed  time.Time
	names      map[uint32]string // by PID; "" when the name could not be read
}

func newMap(load func() (portTables, error), exeName func(uint32) (string, error), now func() time.Time) *Map {
	return &Map{load: load, exeName: exeName, now: now, names: make(map[uint32]string)}
}

// Lookup returns the exe file name (lower case) owning the local port. Hits
// are served from a cache of the socket tables that is read again,
// synchronously, once it is a second old. A miss reads the tables again at
// once, because the socket of a new flow is almost always younger than the
// cache; concurrent misses share one read, and a miss never reads twice in a
// call nor retries right after a failed read. When the port is found but the
// process name cannot be read, it returns ("", pid, false).
func (m *Map) Lookup(proto model.Proto, localPort uint16) (exe string, pid uint32, ok bool) {
	if proto != model.ProtoTCP && proto != model.ProtoUDP {
		return "", 0, false
	}
	// Every socket that exists now is visible to any read counted after this.
	before := m.reads.Load()
	m.mu.Lock()
	defer m.mu.Unlock()

	if age := m.now().Sub(m.refreshed); !m.loaded || age < 0 || age >= refreshInterval {
		m.refresh()
	}
	pid, found := m.find(proto, localPort)
	if !found && m.reads.Load() == before && !m.loadFailed {
		// The cached tables were read before this call began: the socket may be newer.
		m.refresh()
		pid, found = m.find(proto, localPort)
	}
	if !found {
		return "", 0, false
	}
	name, known := m.names[pid]
	if !known {
		if n, err := m.exeName(pid); err == nil {
			name = n
		}
		m.names[pid] = name
	}
	return name, pid, name != ""
}

// find looks the port up in the cached table of proto. Caller holds m.mu.
func (m *Map) find(proto model.Proto, localPort uint16) (uint32, bool) {
	table := m.tables.tcp
	if proto == model.ProtoUDP {
		table = m.tables.udp
	}
	pid, found := table[localPort]
	return pid, found
}

// refresh reads the socket tables again. On failure the old tables stay in
// use until the next allowed refresh. Names of PIDs that no longer own a
// socket are forgotten, so a reused PID is named afresh. Caller holds m.mu.
func (m *Map) refresh() {
	m.reads.Add(1)
	m.refreshed = m.now()
	m.loaded = true
	t, err := m.load()
	m.loadFailed = err != nil
	if err != nil {
		return
	}
	m.tables = t
	live := make(map[uint32]struct{}, len(m.names))
	for _, table := range []map[uint16]uint32{t.tcp, t.udp} {
		for _, pid := range table {
			live[pid] = struct{}{}
		}
	}
	for pid := range m.names {
		if _, ok := live[pid]; !ok {
			delete(m.names, pid)
		}
	}
}
