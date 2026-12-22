package relay

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/balancer"
	"github.com/flopsy2iqq/fespeed/internal/classify"
	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/names"
	"github.com/flopsy2iqq/fespeed/internal/stats"
)

const (
	linkA = model.LinkID("{00000000-0000-0000-0000-00000000000A}")
	linkB = model.LinkID("{00000000-0000-0000-0000-00000000000B}")
	linkC = model.LinkID("{00000000-0000-0000-0000-00000000000C}")
)

var loopbackIP = netip.MustParseAddr("127.0.0.1")

// clock is a fake clock for the time-based logic.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// recHealth records the suspicion accounting.
type recHealth struct {
	mu        sync.Mutex
	timeouts  []model.LinkID
	successes []model.LinkID
}

func (h *recHealth) ConnectTimeout(id model.LinkID) {
	h.mu.Lock()
	h.timeouts = append(h.timeouts, id)
	h.mu.Unlock()
}

func (h *recHealth) ConnectSuccess(id model.LinkID) {
	h.mu.Lock()
	h.successes = append(h.successes, id)
	h.mu.Unlock()
}

func (h *recHealth) get() (timeouts, successes []model.LinkID) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.timeouts), slices.Clone(h.successes)
}

// fakeSource resolves every known link to the loopback interface.
type fakeSource struct {
	mu    sync.Mutex
	links map[model.LinkID]dialer.Link
}

func newFakeSource(ids ...model.LinkID) *fakeSource {
	s := &fakeSource{links: make(map[model.LinkID]dialer.Link)}
	idx := loopbackIndex()
	for _, id := range ids {
		s.links[id] = dialer.Link{ID: id, IPv4: loopbackIP, IfIndex: idx}
	}
	return s
}

func (s *fakeSource) Link(id model.LinkID) (dialer.Link, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.links[id]
	return l, ok
}

func (s *fakeSource) remove(id model.LinkID) {
	s.mu.Lock()
	delete(s.links, id)
	s.mu.Unlock()
}

// set replaces the dial parameters of a link (a new address or interface).
func (s *fakeSource) set(l dialer.Link) {
	s.mu.Lock()
	s.links[l.ID] = l
	s.mu.Unlock()
}

// loopbackIndex returns the interface index of the loopback interface.
func loopbackIndex() uint32 {
	ifs, err := net.Interfaces()
	if err == nil {
		for _, ifc := range ifs {
			if ifc.Flags&net.FlagLoopback != 0 {
				return uint32(ifc.Index)
			}
		}
	}
	return 1
}

// upViews returns balancer views of healthy Up links; the first is primary.
func upViews(ids ...model.LinkID) []balancer.LinkView {
	var out []balancer.LinkView
	for i, id := range ids {
		out = append(out, balancer.LinkView{
			ID: id, State: model.StateUp, Primary: i == 0,
			SRTT: 40 * time.Millisecond, MinRTT: 40 * time.Millisecond,
			CapRxBps: 20e6, CapTxBps: 20e6,
		})
	}
	return out
}

// testDeps builds real balancer, names, classifier and stats on clk with the
// given links Up.
func testDeps(clk *clock, ids ...model.LinkID) Deps {
	b := balancer.New(clk.Now)
	b.Update(upViews(ids...))
	st := stats.New(clk.Now)
	for _, id := range ids {
		st.AddLink(id)
	}
	return Deps{
		Balancer:   b,
		Names:      names.NewTable(clk.Now),
		Classifier: classify.New(clk.Now),
		Stats:      st,
		Sources:    newFakeSource(ids...),
		Health:     &recHealth{},
		Now:        clk.Now,
	}
}

// clientHello builds a TLS record holding a ClientHello for sni, with the
// early_data extension when early is set and pad bytes of padding extension.
func clientHello(sni string, early bool, pad int) []byte {
	var exts []byte
	ext := func(typ uint16, data []byte) {
		exts = binary.BigEndian.AppendUint16(exts, typ)
		exts = binary.BigEndian.AppendUint16(exts, uint16(len(data)))
		exts = append(exts, data...)
	}
	if sni != "" {
		list := []byte{0} // host_name
		list = binary.BigEndian.AppendUint16(list, uint16(len(sni)))
		list = append(list, sni...)
		data := binary.BigEndian.AppendUint16(nil, uint16(len(list)))
		ext(0, append(data, list...))
	}
	if early {
		ext(42, nil)
	}
	if pad > 0 {
		ext(21, make([]byte, pad))
	}
	var body []byte
	body = append(body, 3, 3)
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id
	body = append(body, 0, 2, 0x13, 0x01)    // cipher suites
	body = append(body, 1, 0)                // compression
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	msg := []byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	msg = append(msg, body...)
	rec := []byte{22, 3, 1, byte(len(msg) >> 8), byte(len(msg))}
	return append(rec, msg...)
}
