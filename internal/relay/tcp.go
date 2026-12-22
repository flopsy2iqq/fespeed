package relay

import (
	"context"
	"errors"
	"io"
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
	"github.com/flopsy2iqq/fespeed/internal/netstack"
	"github.com/flopsy2iqq/fespeed/internal/sniff"
	"github.com/flopsy2iqq/fespeed/internal/stats"
)

// copyBuf is the size of the relay copy buffers (plan step 9).
const copyBuf = 32 << 10

var copyPool = sync.Pool{New: func() any {
	b := make([]byte, copyBuf)
	return &b
}}

var errNoLink = errors.New("relay: no link can carry the flow")

// appConn is an accepted app connection (*netstack.TCPConn).
type appConn interface {
	net.Conn
	CloseWrite() error
	Abort()
}

// tcpRequest is an unanswered SYN (*netstack.TCPRequest).
type tcpRequest interface {
	addrs() (src, dst netip.AddrPort)
	accept() (appConn, error)
	reject()
}

type stackRequest struct{ r *netstack.TCPRequest }

func (s stackRequest) addrs() (src, dst netip.AddrPort) { return s.r.Src, s.r.Dst }
func (s stackRequest) reject()                          { s.r.Reject() }

func (s stackRequest) accept() (appConn, error) {
	c, err := s.r.Accept()
	if err != nil {
		return nil, err
	}
	return c, nil
}

// HandleTCP answers one SYN and relays the connection until it ends (spec
// 6.4, plan steps 1-9). It runs in the forwarder goroutine of the SYN.
func (r *Relay) HandleTCP(req *netstack.TCPRequest) { r.handleTCP(stackRequest{req}) }

func (r *Relay) handleTCP(req tcpRequest) {
	if !r.enter() {
		req.reject()
		return
	}
	defer r.wg.Done()
	src, dst := req.addrs()
	src, dst = normAP(src), normAP(dst)

	if dst.Port() == 53 {
		if r.d.DNS == nil {
			req.reject()
			return
		}
		c, err := req.accept()
		if err != nil {
			return
		}
		r.d.DNS.ServeTCP(r.ctx, c)
		return
	}

	exe := r.procLookup(model.ProtoTCP, src.Port())
	class := r.d.Classifier.Classify(classify.Meta{Proto: model.ProtoTCP, Src: src, Dst: dst, Exe: exe})
	host, known := r.d.Names.Lookup(dst)
	ctx, cancel := context.WithCancel(r.ctx)
	defer cancel()
	s := &tcpSession{r: r, src: src, dst: dst, exe: exe, class: class, host: host, ctx: ctx, cancel: cancel}
	if r.needSniff(dst, known, class) {
		s.serveAcceptFirst(req)
	} else {
		s.serveDialFirst(req)
	}
}

func (r *Relay) procLookup(p model.Proto, port uint16) string {
	if r.d.ProcLookup == nil {
		return ""
	}
	return r.d.ProcLookup(p, port)
}

// tcpSession is one relayed TCP connection.
type tcpSession struct {
	r        *Relay
	src, dst netip.AddrPort
	exe      string
	class    model.FlowClass
	key      string
	dec      balancer.Decision
	app      appConn
	flow     *stats.Flow
	ctx      context.Context // cancelled by abort
	cancel   context.CancelFunc
	pumps    sync.WaitGroup // response pumps

	mu      sync.Mutex
	host    string
	cur     *upstream // the upstream connection in use
	watch   *upstream // the upstream whose first response is awaited
	aborted bool
}

// upstream is one connection to the destination through a link.
type upstream struct {
	conn    *net.TCPConn
	link    model.LinkID
	via     dialer.Link // the dial parameters of link the connection was made with
	rtt     time.Duration
	gotByte chan struct{} // closed on the first server byte
	failed  chan struct{} // closed when the watched stream ends before any server byte

	// Guarded by tcpSession.mu.
	answered bool // the first server byte arrived and goes to the app
	dropped  bool // given up by the watchdog: its pump exits silently
	done     bool // its pump passed the end of the stream to the app
}

func newUpstream(res dialer.Result, via dialer.Link) *upstream {
	return &upstream{
		conn:    res.Conn,
		link:    res.Link,
		via:     via,
		rtt:     res.ConnectRTT,
		gotByte: make(chan struct{}),
		failed:  make(chan struct{}),
	}
}

// serveDialFirst dials before answering the SYN (spec 6.4): a refusal or a
// failure reaches the app as a RST to its SYN.
func (s *tcpSession) serveDialFirst(req tcpRequest) {
	s.key = names.KeyFor(s.host, s.dst.Addr())
	s.dec = s.choose()
	u, err := s.r.dialVia(s.ctx, s.dst, s.dec, "")
	if err != nil {
		req.reject()
		return
	}
	app, err := req.accept()
	if err != nil {
		resetTCP(u.conn)
		return
	}
	s.app = app
	s.run(u, nil)
}

// serveAcceptFirst completes the handshake, reads the SNI or Host and only
// then chooses and dials (spec 6.2, 6.4); a failure resets the connection.
func (s *tcpSession) serveAcceptFirst(req tcpRequest) {
	app, err := req.accept()
	if err != nil {
		return
	}
	s.app = app
	peek, first := sniff.Peek(app, sniffTimeout, sniffLimit)
	if peek.Host != "" {
		s.r.d.Names.LearnSNI(s.dst, peek.Host)
		s.host = peek.Host
	}
	s.key = names.KeyFor(s.host, s.dst.Addr())
	s.dec = s.choose()
	u, err := s.r.dialVia(s.ctx, s.dst, s.dec, "")
	if err != nil {
		app.Abort()
		return
	}
	s.run(u, first)
}

func (s *tcpSession) choose() balancer.Decision {
	return s.r.d.Balancer.Choose(balancer.Request{
		Proto: model.ProtoTCP, Src: s.src, Dst: s.dst, Class: s.class, Host: s.host, Key: s.key,
	})
}

// dialVia dials dst through the links of d except skip and does the
// suspicion accounting. The upstream keeps the dial parameters its link had
// when the dial started.
func (r *Relay) dialVia(ctx context.Context, dst netip.AddrPort, d balancer.Decision, skip model.LinkID) (*upstream, error) {
	attempts := buildAttempts(d, r.d.Sources.Link, skip)
	if len(attempts) == 0 {
		return nil, errNoLink
	}
	res, err := r.dial(ctx, dst, attempts, dialBudget)
	account(r.d.Health, res, err)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(attempts, func(a dialer.Attempt) bool { return a.Link.ID == res.Link })
	if res.Conn == nil || i < 0 {
		resetTCP(res.Conn)
		return nil, errNoLink
	}
	return newUpstream(res, attempts[i].Link), nil
}

// live reports whether the source u was dialled through is still live with
// the address and interface of that dial. A source that was removed,
// disabled or readdressed while the dial ran fails it.
func (r *Relay) live(u *upstream) bool {
	l, ok := r.d.Sources.Link(u.link)
	return ok && l == u.via
}

// track registers a live session for Close; false when the relay is closed.
func (r *Relay) track(s *tcpSession) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.sessions[s] = struct{}{}
	return true
}

func (r *Relay) untrack(s *tcpSession) {
	r.mu.Lock()
	delete(r.sessions, s)
	r.mu.Unlock()
}

// run relays the accepted connection over the dialled upstream until both
// directions end. first holds client bytes already read (sniffed).
func (s *tcpSession) run(u *upstream, first []byte) {
	r := s.r
	s.mu.Lock()
	s.cur = u
	host := s.host
	s.mu.Unlock()
	s.flow = r.d.Stats.StartFlow(stats.FlowMeta{
		Proto: model.ProtoTCP, Src: s.src, Dst: s.dst,
		Host: host, Process: s.exe, Class: s.class, Link: u.link,
	})
	defer s.flow.End()
	if !r.track(s) {
		s.abort()
		return
	}
	defer r.untrack(s)
	s.flow.SetAbort(s.abort)
	if !s.stillLive(u) {
		return
	}

	s.startPump(u)
	s.forward(first)
	s.pumps.Wait()
	s.app.Close()
	s.current().conn.Close()
}

// stillLive resets the session and returns false when the source of u went
// away while u was dialled (spec 6.12). LinkDown resets only the flows
// registered on the link when it runs, so this check must follow the
// registration of the flow on u's link (StartFlow or SetLink): the engine
// publishes its source view before it calls LinkDown, so either LinkDown
// finds the flow or this check sees the new view.
func (s *tcpSession) stillLive(u *upstream) bool {
	if s.r.live(u) {
		return true
	}
	s.r.log.Debug("relay: source gone during the dial", "dst", s.dst, "link", u.link)
	s.abort()
	return false
}

func (s *tcpSession) current() *upstream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur
}

// abort resets both sides (Flow.Abort, LinkDown, Close).
func (s *tcpSession) abort() {
	s.mu.Lock()
	if s.aborted {
		s.mu.Unlock()
		return
	}
	s.aborted = true
	u := s.cur
	s.mu.Unlock()
	s.cancel()
	s.app.Abort()
	if u != nil {
		resetTCP(u.conn)
	}
}

// resetTCP closes c with a RST.
func resetTCP(c *net.TCPConn) {
	if c == nil {
		return
	}
	c.SetLinger(0)
	c.Close()
}

// forward copies the app's bytes upstream. The first bytes go out first
// (reading them when the sniff did not); a TLS ClientHello among them arms
// the first-response watchdog before anything else is sent (plan step 7).
func (s *tcpSession) forward(first []byte) {
	var err error
	if len(first) == 0 {
		first, err = readFirst(s.app, sniffLimit, s.r.tune.firstSettle)
		s.learnHello(first)
	}
	if len(first) > 0 && !s.sendFirst(first) {
		return
	}
	if err != nil {
		s.endUp(err)
		return
	}
	bp := copyPool.Get().(*[]byte)
	defer copyPool.Put(bp)
	buf := *bp
	for {
		n, err := s.app.Read(buf)
		if n > 0 {
			u := s.current()
			if _, werr := u.conn.Write(buf[:n]); werr != nil {
				s.app.Abort()
				resetTCP(u.conn)
				return
			}
			s.flow.AddTx(n)
		}
		if err != nil {
			s.endUp(err)
			return
		}
	}
}

// endUp passes the end of the app's stream upstream: FIN for EOF, RST for
// anything else.
func (s *tcpSession) endUp(err error) {
	u := s.current()
	if errors.Is(err, io.EOF) {
		u.conn.CloseWrite()
		return
	}
	resetTCP(u.conn)
}

// learnHello names the flow from the SNI of a ClientHello read on the
// dial-first path.
func (s *tcpSession) learnHello(first []byte) {
	if len(first) == 0 || first[0] != tlsHandshake {
		return
	}
	res, need, err := sniff.ParseTLS(first)
	if err != nil || need || res.Host == "" {
		return
	}
	s.r.d.Names.LearnSNI(s.dst, res.Host)
	s.mu.Lock()
	set := s.host == ""
	if set {
		s.host = res.Host
	}
	s.mu.Unlock()
	if set {
		s.flow.SetHost(res.Host)
	}
}

// sendFirst sends the first client bytes and, when they are a watchable
// ClientHello, waits for the first response (spec 6.4). false ends the
// session: the app was reset.
func (s *tcpSession) sendFirst(first []byte) bool {
	u, armed := s.arm(first)
	_, werr := u.conn.Write(first)
	if werr == nil {
		s.flow.AddTx(len(first))
	}
	if !armed {
		if werr != nil {
			s.app.Abort()
			resetTCP(u.conn)
			return false
		}
		return true
	}
	return s.awaitFirstResponse(u, first, werr != nil)
}

// arm starts watching the current upstream when first is a ClientHello
// without early_data, no server byte has arrived yet and another candidate
// is left to redial through.
func (s *tcpSession) arm(first []byte) (*upstream, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.cur
	if s.aborted || u.answered || u.done || !watchable(first) {
		return u, false
	}
	if len(buildAttempts(s.dec, s.r.d.Sources.Link, u.link)) == 0 {
		return u, false
	}
	s.watch = u
	return u, true
}

// awaitFirstResponse waits for the first server byte of u. When none arrives
// within the watchdog time, or the stream ends first, it penalises (key,
// link) and redials once through the other candidates, replaying first.
func (s *tcpSession) awaitFirstResponse(u *upstream, first []byte, failed bool) bool {
	r := s.r
	// A link that is receiving other traffic delays a ServerHello in its
	// queue; a whitelist block shows on an idle link too. So a busy link gets
	// a longer wait, and its first silent response is not yet penalised: a
	// 10-minute penalty for steamcontent.com cut a loaded phone out of a
	// whole Steam download.
	busy := r.busy(u.link)
	if !failed {
		wait := r.tune.watchdog(u.rtt)
		if busy {
			wait = max(wait, r.tune.busyWait)
		}
		timer := time.NewTimer(wait)
		select {
		case <-u.gotByte:
		case <-u.failed:
			failed = true
		case <-timer.C:
			failed = true
		case <-s.ctx.Done():
		}
		timer.Stop()
	}

	s.mu.Lock()
	if s.watch == u {
		s.watch = nil
	}
	if s.aborted {
		s.mu.Unlock()
		return false
	}
	if !failed || u.answered {
		s.mu.Unlock()
		return true
	}
	u.dropped = true
	s.mu.Unlock()

	resetTCP(u.conn)
	if !busy || r.strike(s.key, u.link) {
		r.d.Balancer.Penalize(s.key, u.link)
	}
	r.log.Debug("relay: no first response, redialling", "dst", s.dst, "key", s.key, "link", u.link)
	nu, err := r.dialVia(s.ctx, s.dst, s.dec, u.link)
	if err != nil {
		s.app.Abort()
		return false
	}
	s.mu.Lock()
	if s.aborted {
		s.mu.Unlock()
		resetTCP(nu.conn)
		return false
	}
	s.cur = nu
	s.mu.Unlock()
	s.flow.SetLink(nu.link)
	if !s.stillLive(nu) {
		return false
	}
	s.startPump(nu)
	if _, err := nu.conn.Write(first); err != nil {
		s.app.Abort()
		resetTCP(nu.conn)
		return false
	}
	s.flow.AddTx(len(first))
	return true
}

func (s *tcpSession) startPump(u *upstream) {
	s.pumps.Add(1)
	go func() {
		defer s.pumps.Done()
		s.pump(u)
	}()
}

// pump copies the server's bytes of u to the app. The first byte confirms
// the link (plan step 8); the end of the stream goes on to the app as FIN or
// RST unless the watchdog takes it.
func (s *tcpSession) pump(u *upstream) {
	bp := copyPool.Get().(*[]byte)
	defer copyPool.Put(bp)
	buf := *bp
	answered := false
	for {
		n, err := u.conn.Read(buf)
		if n > 0 {
			if !answered {
				if !s.answer(u) {
					return
				}
				answered = true
			}
			if _, werr := s.app.Write(buf[:n]); werr != nil {
				s.app.Abort()
				resetTCP(u.conn)
				return
			}
			s.flow.AddRx(n)
		}
		if err != nil {
			if !s.ended(u, answered) {
				return
			}
			if errors.Is(err, io.EOF) {
				s.app.CloseWrite()
			} else {
				s.app.Abort()
			}
			return
		}
	}
}

// answer records the first server byte of u; false when the watchdog
// already gave u up.
func (s *tcpSession) answer(u *upstream) bool {
	s.mu.Lock()
	if u.dropped {
		s.mu.Unlock()
		return false
	}
	u.answered = true
	host := s.host
	s.mu.Unlock()
	close(u.gotByte)
	s.r.d.Balancer.Confirm(s.key, host, u.link, s.dst.Addr(), u.rtt)
	return true
}

// ended decides who handles the end of u's stream: false when the watchdog
// does or u was given up, true when it goes on to the app.
func (s *tcpSession) ended(u *upstream, answered bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u.dropped {
		return false
	}
	if !answered && s.watch == u {
		close(u.failed)
		return false
	}
	u.done = true
	return true
}

const tlsHandshake = 0x16

// readFirst reads the first client bytes on the dial-first path. The first
// read waits as long as the client takes (nothing is held back meanwhile);
// when the bytes start a TLS ClientHello that is not complete, the rest is
// awaited for settle at most. It returns the bytes and the read error that
// ended reading, if any; running out of settle time is not an error.
func readFirst(c net.Conn, limit int, settle time.Duration) ([]byte, error) {
	buf := make([]byte, 0, min(limit, 4<<10))
	read := func() error {
		if len(buf) == cap(buf) {
			grown := make([]byte, len(buf), min(limit, 2*cap(buf)))
			copy(grown, buf)
			buf = grown
		}
		n, err := c.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		return err
	}
	if err := read(); err != nil {
		return buf, err
	}
	if !helloIncomplete(buf) {
		return buf, nil
	}
	if err := c.SetReadDeadline(time.Now().Add(settle)); err != nil {
		return buf, nil
	}
	defer c.SetReadDeadline(time.Time{})
	for len(buf) < limit && helloIncomplete(buf) {
		if err := read(); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return buf, nil
			}
			return buf, err
		}
	}
	return buf, nil
}

// helloIncomplete reports whether b is the valid start of a TLS ClientHello
// that needs more bytes.
func helloIncomplete(b []byte) bool {
	if len(b) == 0 || b[0] != tlsHandshake {
		return false
	}
	_, need, err := sniff.ParseTLS(b)
	return err == nil && need
}
