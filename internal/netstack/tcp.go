package netstack

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// TCP keepalive towards the app (as tun2socks).
const (
	keepaliveIdle     = 60 * time.Second
	keepaliveInterval = 30 * time.Second
	keepaliveCount    = 9
)

var errCompleted = errors.New("netstack: TCP request already accepted or rejected")

// TCPRequest is a SYN from an app that has not been answered yet. Src is
// the app, Dst the destination it wants. Exactly one of Accept or Reject
// must be called; later calls fail (Accept) or do nothing (Reject).
type TCPRequest struct {
	Src, Dst netip.AddrPort

	req *tcp.ForwarderRequest
	log *slog.Logger
	// stackClosed is the Stack's closed flag: a handshake on a closed stack
	// could block until the SYN-ACK retransmissions run out.
	stackClosed *atomic.Bool
	mu          sync.Mutex
	done        bool
}

// handleTCP is the forwarder callback; gVisor runs it in its own goroutine
// per SYN.
func (ns *Stack) handleTCP(fr *tcp.ForwarderRequest) {
	id := fr.ID()
	r := &TCPRequest{
		Src:         netip.AddrPortFrom(addrFrom(id.RemoteAddress), id.RemotePort),
		Dst:         netip.AddrPortFrom(addrFrom(id.LocalAddress), id.LocalPort),
		req:         fr,
		log:         ns.log,
		stackClosed: &ns.closed,
	}
	if ns.h.TCP == nil || ns.closed.Load() {
		r.Reject()
		return
	}
	ns.h.TCP(r)
}

// Accept completes the handshake with the app (CreateEndpoint), sets
// keepalive (idle 60 s, interval 30 s, count 9) and returns the connection.
// It blocks until the app answers the SYN-ACK or the handshake fails.
func (r *TCPRequest) Accept() (*TCPConn, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return nil, errCompleted
	}
	r.done = true
	if r.stackClosed != nil && r.stackClosed.Load() {
		r.req.Complete(true)
		return nil, errClosed
	}

	var wq waiter.Queue
	ep, terr := r.req.CreateEndpoint(&wq)
	if terr != nil {
		// RST: do not leave a half-open connection behind.
		r.req.Complete(true)
		return nil, fmt.Errorf("netstack: accept %v -> %v: %s", r.Src, r.Dst, terr)
	}
	r.req.Complete(false)
	if err := setKeepalive(ep); err != nil {
		r.log.Debug("netstack: set TCP keepalive", "src", r.Src, "dst", r.Dst, "err", err)
	}
	return &TCPConn{TCPConn: gonet.NewTCPConn(&wq, ep), ep: ep, src: r.Src, dst: r.Dst}, nil
}

// Reject answers the SYN with a RST (r.Complete(true)): the app gets
// "connection refused" and may try its next address.
func (r *TCPRequest) Reject() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return
	}
	r.done = true
	r.req.Complete(true)
}

func setKeepalive(ep tcpip.Endpoint) error {
	ep.SocketOptions().SetKeepAlive(true)
	idle := tcpip.KeepaliveIdleOption(keepaliveIdle)
	if err := ep.SetSockOpt(&idle); err != nil {
		return fmt.Errorf("idle: %s", err)
	}
	interval := tcpip.KeepaliveIntervalOption(keepaliveInterval)
	if err := ep.SetSockOpt(&interval); err != nil {
		return fmt.Errorf("interval: %s", err)
	}
	if err := ep.SetSockOptInt(tcpip.KeepaliveCountOption, keepaliveCount); err != nil {
		return fmt.Errorf("count: %s", err)
	}
	return nil
}

// TCPConn is an accepted connection with the app. It implements net.Conn;
// LocalAddr is the destination the app dialled, RemoteAddr the app.
type TCPConn struct {
	*gonet.TCPConn
	ep       tcpip.Endpoint
	src, dst netip.AddrPort
	closed   atomic.Bool
}

// Close closes the connection gracefully (FIN).
func (c *TCPConn) Close() error {
	c.closed.Store(true)
	return c.TCPConn.Close()
}

// CloseWrite sends a FIN to the app and keeps reading.
func (c *TCPConn) CloseWrite() error { return c.TCPConn.CloseWrite() }

// Abort resets the connection (tcpip.Endpoint.Abort: RST to the app) and
// releases it. It does nothing after Close.
func (c *TCPConn) Abort() {
	if c.closed.Swap(true) {
		return
	}
	c.ep.Abort()
	c.ep.Close()
}

// Src returns the app side.
func (c *TCPConn) Src() netip.AddrPort { return c.src }

// Dst returns the destination the app connected to.
func (c *TCPConn) Dst() netip.AddrPort { return c.dst }
