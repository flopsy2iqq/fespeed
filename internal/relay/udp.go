package relay

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/balancer"
	"github.com/flopsy2iqq/fespeed/internal/classify"
	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/names"
	"github.com/flopsy2iqq/fespeed/internal/netstack"
	"github.com/flopsy2iqq/fespeed/internal/stats"
)

// UDP limits and lifetimes (spec 6.6).
const (
	maxUDPMappings = 4096
	udpIdle        = 120 * time.Second
	udpIdleShort   = 30 * time.Second // UDP/443 and P2P
	maxDatagram    = 65535
	// maxReadFailures is how many receive errors in a row an outgoing socket
	// survives. Windows fails a receive on an unconnected socket with
	// WSAECONNRESET when an earlier datagram drew an ICMP error, so single
	// failures are expected.
	maxReadFailures = 1000
)

// packetConn is an outgoing unconnected UDP socket bound to one link
// (*net.UDPConn from dialer.ListenUDP).
type packetConn interface {
	ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
	Close() error
}

func listenUDP(l dialer.Link) (packetConn, error) {
	c, err := dialer.ListenUDP(l)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// udpApp is the stack side of one app 4-tuple (*netstack.UDPConn).
type udpApp interface {
	net.Conn
	Src() netip.AddrPort
	Dst() netip.AddrPort
}

var datagramPool = sync.Pool{New: func() any {
	b := make([]byte, maxDatagram)
	return &b
}}

// HandleUDP serves one gVisor 4-tuple until it closes (spec 6.6): port 53
// goes to the DNS server; everything else joins the mapping of its app
// socket and is sent through that mapping's socket on the chosen link.
func (r *Relay) HandleUDP(c *netstack.UDPConn) { r.handleUDP(c) }

func (r *Relay) handleUDP(c udpApp) {
	if !r.enter() {
		c.Close()
		return
	}
	defer r.wg.Done()
	r.serveUDP(c)
}

func (r *Relay) serveUDP(c udpApp) {
	if c.Dst().Port() == 53 {
		if r.d.DNS == nil {
			c.Close()
			return
		}
		r.d.DNS.ServeUDP(r.ctx, c)
		return
	}
	bp := datagramPool.Get().(*[]byte)
	defer datagramPool.Put(bp)
	buf := *bp

	n, err := c.Read(buf)
	if err != nil {
		c.Close()
		return
	}
	t := r.udp.attach(c, buf[:n])
	if t == nil {
		c.Close()
		if !r.isClosed() {
			// No link can carry the flow: fail the app's socket at once.
			r.portUnreachable(c.Src(), c.Dst())
		}
		return
	}
	t.send(buf[:n])
	for {
		n, err := c.Read(buf)
		if err != nil {
			break
		}
		t.send(buf[:n])
	}
	t.close()
}

// portUnreachable tells the app that remote is gone (spec 6.8).
func (r *Relay) portUnreachable(app, remote netip.AddrPort) {
	if r.d.WriteRaw == nil {
		return
	}
	if err := r.d.WriteRaw(icmpPortUnreachable(app, remote, nil)); err != nil {
		r.log.Debug("relay: inject ICMP port unreachable", "app", app, "remote", remote, "err", err)
	}
}

// udpTable holds the mappings, one per app source address (spec 6.6).
//
// Lock order: udpTable.mu, then udpMapping.mu, then the stats registry.
type udpTable struct {
	r         *Relay
	evictions atomic.Uint64

	mu     sync.Mutex
	closed bool
	maps   map[netip.AddrPort]*udpMapping
}

func newUDPTable(r *Relay) *udpTable {
	return &udpTable{r: r, maps: make(map[netip.AddrPort]*udpMapping)}
}

// udpMapping is the state of one app source: the link (or, for P2P, the link
// of every remote IP), one outgoing socket per link and the live 4-tuples.
type udpMapping struct {
	u        *udpTable
	src      netip.AddrPort
	lastUsed atomic.Int64 // UnixNano of the last datagram either way

	mu       sync.Mutex
	closed   bool
	initDone bool
	exe      string
	class    model.FlowClass // class of the first flow
	p2p      bool
	quic     bool // first flow to UDP/443: the mapping moves on link failure
	first    balancer.Request
	link     model.LinkID // non-P2P: the link of the mapping
	socks    map[model.LinkID]*udpSocket
	remotes  map[netip.Addr]model.LinkID // P2P: the link of each remote IP
	tuples   map[netip.AddrPort]*udpTuple
}

// udpSocket is one outgoing socket of a mapping.
type udpSocket struct {
	m      *udpMapping
	link   model.LinkID
	conn   packetConn
	lastRx atomic.Int64 // UnixNano, 0 = never
	closed atomic.Bool

	users     int       // live 4-tuples sending through it; guarded by m.mu
	idleSince time.Time // when users dropped to 0; guarded by m.mu
}

// udpTuple is one app 4-tuple (gVisor UDPConn).
type udpTuple struct {
	m      *udpMapping
	app    udpApp
	remote netip.AddrPort
	idle   time.Duration
	flow   *stats.Flow
	sock   atomic.Pointer[udpSocket] // changed only under m.mu
	last   atomic.Int64              // UnixNano of the last datagram either way
	once   sync.Once
}

func unixNano(t time.Time) int64 { return t.UnixNano() }

func fromUnixNano(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

func normAP(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func (u *udpTable) len() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.maps)
}

func (u *udpTable) snapshot() []*udpMapping {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]*udpMapping, 0, len(u.maps))
	for _, m := range u.maps {
		out = append(out, m)
	}
	return out
}

// attach adds the 4-tuple c, whose first datagram is first, to the mapping
// of its source, creating the mapping when needed. It returns nil when no
// link can carry it or the relay is closed.
func (u *udpTable) attach(c udpApp, first []byte) *udpTuple {
	src, dst := normAP(c.Src()), normAP(c.Dst())
	for {
		m, evicted := u.mapping(src)
		if evicted != nil {
			evicted.shutdown(false)
		}
		if m == nil {
			return nil
		}
		if t, retry := m.add(c, dst, first); !retry {
			return t
		}
	}
}

// mapping returns the mapping of src, creating it. When the table is full
// the least recently used mapping is taken out and returned as evicted for
// the caller to shut down.
func (u *udpTable) mapping(src netip.AddrPort) (m, evicted *udpMapping) {
	now := u.r.now()
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil, nil
	}
	if m := u.maps[src]; m != nil {
		return m, nil
	}
	if len(u.maps) >= u.r.tune.maxMappings {
		for _, c := range u.maps {
			if evicted == nil || c.lastUsed.Load() < evicted.lastUsed.Load() {
				evicted = c
			}
		}
		delete(u.maps, evicted.src)
		u.evictions.Add(1)
		u.r.log.Debug("relay: UDP mapping limit reached, evicting the oldest", "src", evicted.src)
	}
	m = &udpMapping{
		u:       u,
		src:     src,
		socks:   make(map[model.LinkID]*udpSocket),
		remotes: make(map[netip.Addr]model.LinkID),
		tuples:  make(map[netip.AddrPort]*udpTuple),
	}
	m.lastUsed.Store(unixNano(now))
	u.maps[src] = m
	return m, evicted
}

// remove drops m from the table if it is still there.
func (u *udpTable) remove(m *udpMapping) {
	u.mu.Lock()
	if u.maps[m.src] == m {
		delete(u.maps, m.src)
	}
	u.mu.Unlock()
}

// sweep closes 4-tuples idle for 120 s (30 s for UDP/443 and P2P), then
// sockets without a 4-tuple for 120 s (30 s for UDP/443 and P2P mappings),
// then mappings left with neither.
func (u *udpTable) sweep(now time.Time) {
	for _, m := range u.snapshot() {
		var idle []*udpTuple
		var socks []*udpSocket
		m.mu.Lock()
		if m.closed {
			m.mu.Unlock()
			continue
		}
		for _, t := range m.tuples {
			if now.Sub(fromUnixNano(t.last.Load())) >= t.idle {
				idle = append(idle, t)
			}
		}
		linger := m.lingerLocked()
		for id, s := range m.socks {
			if s.users <= 0 && now.Sub(s.idleSince) >= linger {
				delete(m.socks, id)
				m.forgetLinkLocked(id)
				socks = append(socks, s)
			}
		}
		empty := len(m.tuples) == 0 && len(m.socks) == 0
		if empty {
			m.closed = true
		}
		m.mu.Unlock()
		for _, t := range idle {
			t.close()
		}
		for _, s := range socks {
			s.shutdown()
		}
		if empty {
			u.remove(m)
		}
	}
}

// linkDown handles the UDP part of spec 6.8 for every mapping.
func (u *udpTable) linkDown(id model.LinkID, osEvent bool, now time.Time) {
	for _, m := range u.snapshot() {
		m.linkDown(id, osEvent, now)
	}
}

// closeAll shuts every mapping down without telling the apps.
func (u *udpTable) closeAll() {
	u.mu.Lock()
	u.closed = true
	maps := make([]*udpMapping, 0, len(u.maps))
	for _, m := range u.maps {
		maps = append(maps, m)
	}
	clear(u.maps)
	u.mu.Unlock()
	for _, m := range maps {
		m.shutdown(false)
	}
}

// add registers the 4-tuple c -> dst. retry is true when m was closed
// meanwhile and the caller must look the mapping up again.
func (m *udpMapping) add(c udpApp, dst netip.AddrPort, first []byte) (t *udpTuple, retry bool) {
	r := m.u.r
	now := r.now()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, true
	}
	if !m.initDone {
		m.initLocked(dst, first)
	}
	if r.d.Classifier.ObserveUDP(m.src, dst.Addr()) && !m.p2p {
		m.becomeP2PLocked()
	}
	host, _ := r.d.Names.Lookup(dst)
	s := m.socketForLocked(dst, host, now)
	if s == nil {
		empty := len(m.tuples) == 0 && len(m.socks) == 0
		if empty {
			m.closed = true
		}
		m.mu.Unlock()
		if empty {
			m.u.remove(m)
		}
		return nil, false
	}
	class := m.class
	idle := udpIdle
	if m.p2p {
		class = model.ClassP2P
	}
	if m.p2p || dst.Port() == 443 {
		idle = udpIdleShort
	}
	t = &udpTuple{m: m, app: c, remote: dst, idle: idle}
	t.sock.Store(s)
	t.last.Store(unixNano(now))
	s.users++
	t.flow = r.d.Stats.StartFlow(stats.FlowMeta{
		Proto: model.ProtoUDP, Src: m.src, Dst: dst,
		Host: host, Process: m.exe, Class: class, Link: s.link,
	})
	// A 4-tuple that is still closing may hold the slot; it removes only itself.
	m.tuples[dst] = t
	m.lastUsed.Store(unixNano(now))
	m.mu.Unlock()
	t.flow.SetAbort(t.close)
	return t, false
}

// initLocked classifies the mapping by its first flow.
func (m *udpMapping) initLocked(dst netip.AddrPort, first []byte) {
	r := m.u.r
	m.exe = r.procLookup(model.ProtoUDP, m.src.Port())
	m.class = r.d.Classifier.Classify(classify.Meta{
		Proto: model.ProtoUDP, Src: m.src, Dst: dst, Exe: m.exe, FirstData: first,
	})
	m.p2p = m.class == model.ClassP2P
	m.quic = !m.p2p && dst.Port() == 443
	m.initDone = true
}

// becomeP2PLocked turns a mapping P2P (fan-out, spec 6.1): remotes already
// seen keep the mapping's link, new ones are placed one by one.
func (m *udpMapping) becomeP2PLocked() {
	m.p2p, m.quic = true, false
	for remote, t := range m.tuples {
		if s := t.sock.Load(); s != nil {
			m.remotes[remote.Addr()] = s.link
		}
	}
}

// lingerLocked is how long a socket outlives its last 4-tuple.
func (m *udpMapping) lingerLocked() time.Duration {
	if m.p2p || m.quic {
		return udpIdleShort
	}
	return udpIdle
}

// forgetLinkLocked drops the P2P placements on a link whose socket is gone.
func (m *udpMapping) forgetLinkLocked(id model.LinkID) {
	for ip, l := range m.remotes {
		if l == id {
			delete(m.remotes, ip)
		}
	}
}

// socketForLocked returns the socket the 4-tuple to dst sends through,
// choosing a link and opening a socket when needed; nil when no link can
// carry it.
func (m *udpMapping) socketForLocked(dst netip.AddrPort, host string, now time.Time) *udpSocket {
	r := m.u.r
	if !m.p2p {
		if s := m.socks[m.link]; m.link != "" && s != nil {
			return s
		}
		req := balancer.Request{
			Proto: model.ProtoUDP, Src: m.src, Dst: dst, Class: m.class,
			Host: host, Key: names.KeyFor(host, dst.Addr()),
		}
		s := m.openChosenLocked(r.d.Balancer.Choose(req), "", now)
		if s == nil {
			return nil
		}
		m.first, m.link = req, s.link
		return s
	}
	ip := dst.Addr()
	if id, ok := m.remotes[ip]; ok {
		if s := m.socks[id]; s != nil {
			return s
		}
		if s := m.openLocked(id, now); s != nil {
			return s
		}
		delete(m.remotes, ip)
	}
	d := r.d.Balancer.Choose(balancer.Request{
		Proto: model.ProtoUDP, Src: m.src, Dst: dst, Class: model.ClassP2P, Key: names.SubnetKey(ip),
	})
	s := m.openChosenLocked(d, "", now)
	if s == nil {
		return nil
	}
	m.remotes[ip] = s.link
	return s
}

// openChosenLocked returns the socket of the first link of d (other than
// skip) that has one or can open one.
func (m *udpMapping) openChosenLocked(d balancer.Decision, skip model.LinkID, now time.Time) *udpSocket {
	for _, id := range append([]model.LinkID{d.Link}, d.Fallbacks...) {
		if id == "" || id == skip {
			continue
		}
		if s := m.socks[id]; s != nil {
			return s
		}
		if s := m.openLocked(id, now); s != nil {
			return s
		}
	}
	return nil
}

// openLocked opens the mapping's socket on link id and starts its reader.
func (m *udpMapping) openLocked(id model.LinkID, now time.Time) *udpSocket {
	r := m.u.r
	l, ok := r.d.Sources.Link(id)
	if !ok {
		return nil
	}
	conn, err := r.listen(l)
	if err != nil {
		r.log.Debug("relay: open UDP socket", "link", id, "src", m.src, "err", err)
		return nil
	}
	s := &udpSocket{m: m, link: id, conn: conn, idleSince: now}
	m.socks[id] = s
	r.wg.Add(1)
	go s.read()
	return s
}

// tupleFor returns the 4-tuple of remote that sends through s.
func (m *udpMapping) tupleFor(remote netip.AddrPort, s *udpSocket) *udpTuple {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tuples[remote]
	if t == nil || t.sock.Load() != s {
		return nil
	}
	return t
}

// linkDown applies spec 6.8 to the mapping's socket on link id: a QUIC
// mapping with live 4-tuples moves to another link; otherwise the 4-tuples
// on the link close and their apps get an ICMP port unreachable. With
// osEvent false a socket that received within 2 s is left alone.
func (m *udpMapping) linkDown(id model.LinkID, osEvent bool, now time.Time) {
	m.mu.Lock()
	s := m.socks[id]
	if m.closed || s == nil {
		m.mu.Unlock()
		return
	}
	if !osEvent && receivedWithin(fromUnixNano(s.lastRx.Load()), now, liveRx) {
		m.mu.Unlock()
		return
	}
	if !m.p2p {
		// A lingering socket without 4-tuples has nothing to move: opening
		// one elsewhere would only add a pending bulk flow to the balancer.
		if m.quic && s.users > 0 && m.moveLocked(s, now) {
			m.mu.Unlock()
			s.shutdown()
			return
		}
		m.mu.Unlock()
		m.shutdown(true)
		m.u.remove(m)
		return
	}
	delete(m.socks, id)
	m.forgetLinkLocked(id)
	var victims []*udpTuple
	for _, t := range m.tuples {
		if t.sock.Load() == s {
			victims = append(victims, t)
		}
	}
	empty := len(m.socks) == 0 && len(m.tuples) == len(victims)
	if empty {
		m.closed = true
	}
	m.mu.Unlock()
	for _, t := range victims {
		t.close()
		m.u.r.portUnreachable(m.src, t.remote)
	}
	s.shutdown()
	if empty {
		m.u.remove(m)
	}
}

// moveLocked re-opens a QUIC mapping on the best other candidate and moves
// its 4-tuples there; false when there is none.
func (m *udpMapping) moveLocked(old *udpSocket, now time.Time) bool {
	r := m.u.r
	ns := m.openChosenLocked(r.d.Balancer.Choose(m.first), old.link, now)
	if ns == nil {
		return false
	}
	delete(m.socks, old.link)
	m.link = ns.link
	for _, t := range m.tuples {
		if t.sock.Load() == old {
			t.sock.Store(ns)
			t.flow.SetLink(ns.link)
			ns.users++
		}
	}
	return true
}

// shutdown closes the mapping, its 4-tuples and its sockets; with icmp every
// app gets an ICMP port unreachable for its remote.
func (m *udpMapping) shutdown(icmp bool) {
	m.mu.Lock()
	m.closed = true
	tuples := make([]*udpTuple, 0, len(m.tuples))
	for _, t := range m.tuples {
		tuples = append(tuples, t)
	}
	socks := make([]*udpSocket, 0, len(m.socks))
	for _, s := range m.socks {
		socks = append(socks, s)
	}
	clear(m.socks)
	m.mu.Unlock()
	for _, t := range tuples {
		t.close()
		if icmp {
			m.u.r.portUnreachable(m.src, t.remote)
		}
	}
	for _, s := range socks {
		s.shutdown()
	}
}

// read dispatches what remotes send to the 4-tuple of that exact remote
// (address-and-port-dependent filtering); anything else is dropped.
func (s *udpSocket) read() {
	r := s.m.u.r
	defer r.wg.Done()
	bp := datagramPool.Get().(*[]byte)
	defer datagramPool.Put(bp)
	buf := *bp
	fails := 0
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if s.closed.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			if fails++; fails > maxReadFailures {
				r.log.Debug("relay: UDP socket keeps failing, closing it", "link", s.link, "src", s.m.src, "err", err)
				s.m.dropSocket(s)
				return
			}
			continue
		}
		fails = 0
		t := s.m.tupleFor(normAP(from), s)
		if t == nil {
			continue
		}
		now := unixNano(r.now())
		s.lastRx.Store(now)
		if _, err := t.app.Write(buf[:n]); err == nil {
			t.flow.AddRx(n)
		}
		t.last.Store(now)
		s.m.lastUsed.Store(now)
	}
}

// dropSocket closes a broken socket and the 4-tuples sending through it.
func (m *udpMapping) dropSocket(s *udpSocket) {
	m.mu.Lock()
	if m.socks[s.link] == s {
		delete(m.socks, s.link)
		m.forgetLinkLocked(s.link)
	}
	var victims []*udpTuple
	for _, t := range m.tuples {
		if t.sock.Load() == s {
			victims = append(victims, t)
		}
	}
	m.mu.Unlock()
	for _, t := range victims {
		t.close()
	}
	s.shutdown()
}

func (s *udpSocket) shutdown() {
	if s.closed.Swap(true) {
		return
	}
	s.conn.Close()
}

// send forwards one datagram of the app to the remote.
func (t *udpTuple) send(b []byte) {
	now := unixNano(t.m.u.r.now())
	if _, err := t.sock.Load().conn.WriteToUDPAddrPort(b, t.remote); err == nil {
		t.flow.AddTx(len(b))
	}
	t.last.Store(now)
	t.m.lastUsed.Store(now)
}

// close closes the 4-tuple; it is idempotent.
func (t *udpTuple) close() {
	t.once.Do(func() {
		t.app.Close()
		m := t.m
		now := m.u.r.now()
		m.mu.Lock()
		if m.tuples[t.remote] == t {
			delete(m.tuples, t.remote)
		}
		if s := t.sock.Load(); s != nil {
			if s.users--; s.users <= 0 {
				s.idleSince = now
			}
		}
		m.mu.Unlock()
		t.flow.End()
	})
}
