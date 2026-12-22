//go:build windows

package ipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"runtime/debug"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
)

// pipeName and pipeSDDL are the values used by Listen and Dial. Tests
// override them; production code never does.
var (
	pipeName = PipeName
	pipeSDDL = PipeSDDL
)

const (
	pipeBufferSize = 65536
	// eventQueueLen is the number of events buffered per client before
	// Broadcast starts dropping events for that client.
	eventQueueLen = 256
	// maxInflight bounds concurrently running handlers per client; the
	// reader stops reading while the limit is reached.
	maxInflight = 64
	// writeTimeout disconnects a client that stops reading its pipe.
	writeTimeout = 10 * time.Second
	// Accept failures are retried after acceptRetryDelay; after
	// maxAcceptFailures consecutive failures Serve gives up.
	acceptRetryDelay  = 100 * time.Millisecond
	maxAcceptFailures = 20
)

// Server is the service side of the pipe. Requests from one client are
// handled concurrently; responses and events to a client are written under a
// per-client mutex, one line at a time.
type Server struct {
	ln  net.Listener
	h   HandlerFunc
	log *slog.Logger

	mu      sync.Mutex
	conns   map[*serverConn]struct{}
	closed  bool
	serving bool

	done      chan struct{} // closed by Close
	closeOnce sync.Once
	closeErr  error
	wg        sync.WaitGroup // reader and writer goroutines of every client
}

// Listen creates the pipe \\.\pipe\fespeed with PipeSDDL. The pipe is created
// as the first instance, so Listen fails when another process already owns
// the name. Call Serve to accept clients.
func Listen(h HandlerFunc, log *slog.Logger) (*Server, error) {
	return listen(pipeName, pipeSDDL, h, log)
}

func listen(name, sddl string, h HandlerFunc, log *slog.Logger) (*Server, error) {
	if h == nil {
		return nil, errors.New("ipc: listen: nil handler")
	}
	if log == nil {
		log = slog.Default()
	}
	ln, err := winio.ListenPipe(name, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		InputBufferSize:    pipeBufferSize,
		OutputBufferSize:   pipeBufferSize,
	})
	if err != nil {
		return nil, fmt.Errorf("ipc: listen %s: %w", name, err)
	}
	return &Server{
		ln:    ln,
		h:     h,
		log:   log,
		conns: make(map[*serverConn]struct{}),
		done:  make(chan struct{}),
	}, nil
}

// Serve accepts clients until ctx is done or Close is called; either way the
// server is closed when Serve returns. It returns nil after a normal stop and
// an error when accepting keeps failing. Serve may be called only once.
func (s *Server) Serve(ctx context.Context) error {
	s.mu.Lock()
	if s.serving {
		s.mu.Unlock()
		return errors.New("ipc: Serve called twice")
	}
	s.serving = true
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopped := make(chan struct{})
	defer close(stopped)
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-stopped:
		}
	}()

	failures := 0
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.isClosed() {
				// Close may still be running in another goroutine; wait
				// until every client is disconnected.
				_ = s.Close()
				return nil
			}
			failures++
			if failures >= maxAcceptFailures {
				_ = s.Close()
				return fmt.Errorf("ipc: accept: %w", err)
			}
			s.log.Warn("ipc: accept failed", "err", err)
			select {
			case <-time.After(acceptRetryDelay):
				continue
			case <-s.done:
				_ = s.Close()
				return nil
			}
		}
		failures = 0
		s.addConn(ctx, conn)
	}
}

// Broadcast sends an event to every connected client. It never blocks: a
// client whose queue already holds 256 events misses this one.
func (s *Server) Broadcast(event string, data any) {
	raw, err := json.Marshal(data)
	if err != nil {
		s.log.Warn("ipc: cannot encode event", "event", event, "err", err)
		return
	}
	line, err := encodeLine(Event{Event: event, Data: raw})
	if err != nil {
		s.log.Warn("ipc: cannot encode event", "event", event, "err", err)
		return
	}
	dropped := 0
	s.mu.Lock()
	for c := range s.conns {
		select {
		case c.events <- line:
		default:
			dropped++
		}
	}
	s.mu.Unlock()
	if dropped > 0 {
		s.log.Debug("ipc: event dropped for slow clients", "event", event, "clients", dropped)
	}
}

// Close stops accepting, disconnects every client and waits for the
// connection goroutines to finish. Handlers still running see their context
// cancelled; their late responses are discarded. Close is idempotent.
func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		conns := make([]*serverConn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		s.mu.Unlock()
		close(s.done)
		if err := s.ln.Close(); err != nil {
			s.closeErr = fmt.Errorf("ipc: close listener: %w", err)
		}
		for _, c := range conns {
			c.close()
		}
	})
	s.wg.Wait()
	return s.closeErr
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Server) addConn(ctx context.Context, conn net.Conn) {
	cctx, cancel := context.WithCancel(ctx)
	c := &serverConn{
		s:      s,
		conn:   conn,
		ctx:    cctx,
		cancel: cancel,
		events: make(chan []byte, eventQueueLen),
		sem:    make(chan struct{}, maxInflight),
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		cancel()
		_ = conn.Close()
		return
	}
	s.conns[c] = struct{}{}
	s.wg.Add(2)
	s.mu.Unlock()
	go c.readLoop()
	go c.writeEvents()
}

func (s *Server) removeConn(c *serverConn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

// serverConn is one connected client.
type serverConn struct {
	s      *Server
	conn   net.Conn
	ctx    context.Context
	cancel context.CancelFunc

	wmu    sync.Mutex    // serializes writes of whole lines
	events chan []byte   // encoded event lines waiting to be written
	sem    chan struct{} // in-flight handler slots

	closeOnce sync.Once
}

func (c *serverConn) close() {
	c.closeOnce.Do(func() {
		c.cancel()
		_ = c.conn.Close()
		c.s.removeConn(c)
	})
}

func (c *serverConn) readLoop() {
	defer c.s.wg.Done()
	defer c.close()
	sc := bufio.NewScanner(c.conn)
	sc.Buffer(make([]byte, 0, 4096), maxLineBytes)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var req Request
		if err := json.Unmarshal(line, &req); err != nil {
			c.reply(&Response{Error: Errorf(CodeBadRequest, "неверный запрос: %v", err)})
			continue
		}
		if req.Cmd == "" {
			c.reply(&Response{ID: req.ID, Error: Errorf(CodeBadRequest, "в запросе нет команды")})
			continue
		}
		select {
		case c.sem <- struct{}{}:
		case <-c.ctx.Done():
			return
		}
		go c.handle(req)
	}
	if err := sc.Err(); err != nil && c.ctx.Err() == nil {
		c.s.log.Debug("ipc: client read ended", "err", err)
	}
}

func (c *serverConn) writeEvents() {
	defer c.s.wg.Done()
	for {
		select {
		case line := <-c.events:
			if err := c.writeLine(line); err != nil {
				return
			}
		case <-c.ctx.Done():
			return
		}
	}
}

func (c *serverConn) handle(req Request) {
	defer func() { <-c.sem }()
	c.reply(c.call(req))
}

// call runs the handler and turns its result, error or panic into a
// Response.
func (c *serverConn) call(req Request) (resp *Response) {
	resp = &Response{ID: req.ID}
	defer func() {
		if r := recover(); r != nil {
			c.s.log.Error("ipc: handler panic", "cmd", req.Cmd, "panic", r, "stack", string(debug.Stack()))
			resp.OK, resp.Data = false, nil
			resp.Error = Errorf(CodeInternal, "внутренняя ошибка: %v", r)
		}
	}()
	v, err := c.s.h(c.ctx, req.Cmd, req.Args)
	if err != nil {
		resp.Error = toError(err)
		return resp
	}
	data, err := marshalData(v)
	if err != nil {
		resp.Error = Errorf(CodeInternal, "не удалось закодировать ответ: %v", err)
		return resp
	}
	resp.OK, resp.Data = true, data
	return resp
}

func (c *serverConn) reply(resp *Response) {
	line, err := encodeLine(resp)
	if err != nil {
		c.s.log.Error("ipc: cannot encode response", "id", resp.ID, "err", err)
		return
	}
	_ = c.writeLine(line)
}

// writeLine writes one complete line. A failed or timed-out write leaves the
// stream in an unknown state, so the client is disconnected.
func (c *serverConn) writeLine(line []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.ctx.Err() != nil {
		return c.ctx.Err()
	}
	_ = c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	if _, err := c.conn.Write(line); err != nil {
		c.s.log.Debug("ipc: client write failed", "err", err)
		c.close()
		return err
	}
	return nil
}
