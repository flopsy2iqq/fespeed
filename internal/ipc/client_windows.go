//go:build windows

package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const (
	// eventBufferLen is the capacity of Client.Events. When the consumer
	// falls behind, the oldest buffered event is dropped.
	eventBufferLen = 64
	// clientWriteTimeout bounds a request write when the call context has no
	// earlier deadline.
	clientWriteTimeout = 10 * time.Second
)

// Client is the GUI side of the pipe. Its methods are safe for concurrent
// use; calls are multiplexed over one connection.
type Client struct {
	conn net.Conn
	wmu  sync.Mutex // serializes request writes

	mu      sync.Mutex
	nextID  int64
	pending map[int64]chan *Response
	closed  bool

	events chan Event
	done   chan struct{}
}

// Dial connects to \\.\pipe\fespeed. When verify is not nil, the process id
// of the pipe server (GetNamedPipeServerProcessId) must satisfy it, otherwise
// the connection is closed and an error wrapping ErrUntrustedServer is
// returned. Dial fails at once when the pipe does not exist and retries while
// all pipe instances are busy, until ctx ends.
func Dial(ctx context.Context, verify func(pid uint32) bool) (*Client, error) {
	return dial(ctx, pipeName, verify)
}

func dial(ctx context.Context, name string, verify func(pid uint32) bool) (*Client, error) {
	conn, err := winio.DialPipeContext(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("ipc: dial %s: %w", name, err)
	}
	if verify != nil {
		pid, err := serverPID(conn)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("ipc: dial %s: %w", name, err)
		}
		if !verify(pid) {
			_ = conn.Close()
			return nil, fmt.Errorf("%w (server pid %d)", ErrUntrustedServer, pid)
		}
	}
	c := &Client{
		conn:    conn,
		pending: make(map[int64]chan *Response),
		events:  make(chan Event, eventBufferLen),
		done:    make(chan struct{}),
	}
	go c.readLoop()
	return c, nil
}

// serverPID returns the process id of the server end of a pipe connection.
func serverPID(conn net.Conn) (uint32, error) {
	f, ok := conn.(interface{ Fd() uintptr })
	if !ok {
		return 0, errors.New("pipe handle is not available")
	}
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(f.Fd()), &pid); err != nil {
		return 0, fmt.Errorf("GetNamedPipeServerProcessId: %w", err)
	}
	return pid, nil
}

// Call sends cmd with args (encoded as JSON; nil sends no args) and waits for
// the response. On ok=true the response data is decoded into out when both
// are present. On ok=false the returned error is the *Error from the server.
// It returns ErrClosed when the connection is gone and ctx.Err() when ctx
// ends first.
func (c *Client) Call(ctx context.Context, cmd string, args any, out any) error {
	var raw json.RawMessage
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return fmt.Errorf("ipc: encode args of %s: %w", cmd, err)
		}
		if string(b) != "null" {
			raw = b
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	ch := make(chan *Response, 1)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	c.nextID++
	id := c.nextID
	c.pending[id] = ch
	c.mu.Unlock()

	line, err := encodeLine(Request{ID: id, Cmd: cmd, Args: raw})
	if err != nil {
		c.forget(id)
		return fmt.Errorf("ipc: encode request %s: %w", cmd, err)
	}
	if err := c.write(ctx, line); err != nil {
		c.forget(id)
		return err
	}

	var resp *Response
	select {
	case resp = <-ch:
	case <-ctx.Done():
		c.forget(id)
		return ctx.Err()
	case <-c.done:
		// The response may have arrived just before the connection ended.
		select {
		case resp = <-ch:
		default:
			return ErrClosed
		}
	}

	if !resp.OK {
		if resp.Error == nil {
			return &Error{Code: CodeInternal, Message: "служба отклонила запрос без описания ошибки"}
		}
		return resp.Error
	}
	if out != nil && len(resp.Data) > 0 {
		if err := json.Unmarshal(resp.Data, out); err != nil {
			return fmt.Errorf("ipc: decode result of %s: %w", cmd, err)
		}
	}
	return nil
}

// Events returns the events pushed by the server. The channel is buffered
// (64) and closed when the connection ends.
func (c *Client) Events() <-chan Event { return c.events }

// Done is closed when the connection ends.
func (c *Client) Done() <-chan struct{} { return c.done }

// Close closes the connection and waits for the reader to stop. It is
// idempotent.
func (c *Client) Close() error {
	err := c.conn.Close()
	<-c.done
	if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, winio.ErrFileClosed) {
		return fmt.Errorf("ipc: close: %w", err)
	}
	return nil
}

func (c *Client) forget(id int64) {
	c.mu.Lock()
	delete(c.pending, id)
	c.mu.Unlock()
}

// write sends one request line. A failed write may leave half a line in the
// pipe, so the connection is closed.
func (c *Client) write(ctx context.Context, line []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(clientWriteTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.conn.SetWriteDeadline(deadline)
	if _, err := c.conn.Write(line); err != nil {
		_ = c.conn.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		select {
		case <-c.done:
			return ErrClosed
		default:
		}
		return fmt.Errorf("ipc: send request: %w", err)
	}
	return nil
}

func (c *Client) readLoop() {
	defer c.shutdown()
	sc := bufio.NewScanner(c.conn)
	sc.Buffer(make([]byte, 0, 4096), maxResponseBytes)
	for sc.Scan() {
		var m wireMsg
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			continue // not a message of this protocol
		}
		if m.Event != "" {
			c.pushEvent(Event{Event: m.Event, Data: m.Data})
			continue
		}
		c.mu.Lock()
		ch := c.pending[m.ID]
		delete(c.pending, m.ID)
		c.mu.Unlock()
		if ch != nil {
			ch <- &Response{ID: m.ID, OK: m.OK, Data: m.Data, Error: m.Error}
		}
	}
}

// pushEvent queues ev, dropping the oldest queued event when the consumer is
// behind. Only readLoop sends on c.events.
func (c *Client) pushEvent(ev Event) {
	select {
	case c.events <- ev:
		return
	default:
	}
	select {
	case <-c.events:
	default:
	}
	select {
	case c.events <- ev:
	default:
	}
}

func (c *Client) shutdown() {
	_ = c.conn.Close()
	c.mu.Lock()
	c.closed = true
	c.pending = make(map[int64]chan *Response)
	c.mu.Unlock()
	close(c.events)
	close(c.done)
}
