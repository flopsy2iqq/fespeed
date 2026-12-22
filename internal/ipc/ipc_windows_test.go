package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// testSDDL lets the (non-elevated) test process create every pipe instance.
// The production PipeSDDL denies FILE_CREATE_PIPE_INSTANCE to users, so only
// SYSTEM and administrators can host the pipe.
const testSDDL = "D:P(A;;GA;;;WD)"

const waitLimit = 5 * time.Second

var pipeSeq atomic.Int64

func testPipeName() string {
	return fmt.Sprintf(`\\.\pipe\fespeed-test-%d-%d`, os.Getpid(), pipeSeq.Add(1))
}

// startServer listens on a fresh pipe and serves until the test ends.
func startServer(t *testing.T, h HandlerFunc) (*Server, string) {
	t.Helper()
	return startServerSDDL(t, testSDDL, h)
}

// startServerSDDL is startServer with a chosen pipe security descriptor.
func startServerSDDL(t *testing.T, sddl string, h HandlerFunc) (*Server, string) {
	t.Helper()
	name := testPipeName()
	s, err := listen(name, sddl, h, nil)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = s.Close()
		select {
		case err := <-errc:
			if err != nil {
				t.Errorf("Serve returned %v", err)
			}
		case <-time.After(waitLimit):
			t.Errorf("Serve did not return after Close")
		}
	})
	return s, name
}

func dialTest(t *testing.T, name string) *Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
	defer cancel()
	c, err := dial(ctx, name, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func callCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
	t.Cleanup(cancel)
	return ctx
}

// echoHandler returns the args of "echo" back and fails other commands.
func echoHandler(ctx context.Context, cmd string, args json.RawMessage) (any, error) {
	switch cmd {
	case "echo":
		return args, nil
	case "nil":
		return nil, nil
	}
	return nil, Errorf(CodeUnknownCmd, "неизвестная команда %s", cmd)
}

func waitClosed[T any](t *testing.T, ch <-chan T, what string) {
	t.Helper()
	deadline := time.After(waitLimit)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatalf("%s was not closed", what)
		}
	}
}

func TestCallRoundTrip(t *testing.T) {
	var gotCmd string
	var gotArgs json.RawMessage
	var mu sync.Mutex
	_, name := startServer(t, func(ctx context.Context, cmd string, args json.RawMessage) (any, error) {
		mu.Lock()
		gotCmd, gotArgs = cmd, append(json.RawMessage(nil), args...)
		mu.Unlock()
		return map[string]any{"mode": "max", "n": 3}, nil
	})
	c := dialTest(t, name)

	var out struct {
		Mode string `json:"mode"`
		N    int    `json:"n"`
	}
	if err := c.Call(callCtx(t), "mode.set", map[string]string{"mode": "max"}, &out); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if out.Mode != "max" || out.N != 3 {
		t.Fatalf("out = %+v", out)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotCmd != "mode.set" {
		t.Fatalf("handler cmd = %q", gotCmd)
	}
	if string(gotArgs) != `{"mode":"max"}` {
		t.Fatalf("handler args = %s", gotArgs)
	}
}

func TestCallWithoutArgsAndResult(t *testing.T) {
	argsLen := make(chan int, 1)
	_, name := startServer(t, func(ctx context.Context, cmd string, args json.RawMessage) (any, error) {
		argsLen <- len(args)
		return nil, nil
	})
	c := dialTest(t, name)
	if err := c.Call(callCtx(t), "status.get", nil, nil); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if n := <-argsLen; n != 0 {
		t.Fatalf("handler got %d bytes of args, want none", n)
	}
	// A nil result decodes into out without touching it.
	out := struct{ A int }{A: 42}
	if err := c.Call(callCtx(t), "status.get", nil, &out); err != nil {
		t.Fatalf("Call: %v", err)
	}
	<-argsLen
	if out.A != 42 {
		t.Fatalf("out changed: %+v", out)
	}
}

func TestErrorCodePropagation(t *testing.T) {
	_, name := startServer(t, func(ctx context.Context, cmd string, args json.RawMessage) (any, error) {
		switch cmd {
		case "coded":
			return nil, Errorf(CodeBadArgs, "плохой режим %q", "turbo")
		case "wrapped":
			return nil, fmt.Errorf("engine: %w", Errorf("busy", "занято"))
		case "plain":
			return nil, errors.New("disk on fire")
		case "panic":
			panic("handler exploded")
		}
		return nil, nil
	})
	c := dialTest(t, name)

	cases := []struct {
		cmd      string
		code     string
		contains string
	}{
		{"coded", CodeBadArgs, `плохой режим "turbo"`},
		{"wrapped", "busy", "занято"},
		{"plain", CodeInternal, "disk on fire"},
		{"panic", CodeInternal, "handler exploded"},
	}
	for _, tc := range cases {
		t.Run(tc.cmd, func(t *testing.T) {
			err := c.Call(callCtx(t), tc.cmd, nil, nil)
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("Call error = %v (%T), want *Error", err, err)
			}
			if e.Code != tc.code || !strings.Contains(e.Message, tc.contains) {
				t.Fatalf("error = %+v, want code %q containing %q", e, tc.code, tc.contains)
			}
		})
	}
	// The connection survives handler failures and panics.
	if err := c.Call(callCtx(t), "ok", nil, nil); err != nil {
		t.Fatalf("Call after failures: %v", err)
	}
}

func TestConcurrentCalls(t *testing.T) {
	_, name := startServer(t, func(ctx context.Context, cmd string, args json.RawMessage) (any, error) {
		var n int
		if err := json.Unmarshal(args, &n); err != nil {
			return nil, Errorf(CodeBadArgs, "%v", err)
		}
		// Later requests finish first, so responses arrive out of order.
		time.Sleep(time.Duration(50-n) * time.Millisecond)
		return n * 10, nil
	})
	c := dialTest(t, name)

	const calls = 50
	var wg sync.WaitGroup
	errs := make(chan error, calls)
	for i := 0; i < calls; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var out int
			if err := c.Call(callCtx(t), "mul", i, &out); err != nil {
				errs <- err
				return
			}
			if out != i*10 {
				errs <- fmt.Errorf("call %d got %d", i, out)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestRequestsAreHandledConcurrently(t *testing.T) {
	release := make(chan struct{})
	waiting := make(chan struct{})
	_, name := startServer(t, func(ctx context.Context, cmd string, args json.RawMessage) (any, error) {
		switch cmd {
		case "wait":
			close(waiting)
			select {
			case <-release:
				return "released", nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		case "release":
			close(release)
		}
		return nil, nil
	})
	c := dialTest(t, name)

	got := make(chan error, 1)
	go func() {
		var out string
		err := c.Call(callCtx(t), "wait", nil, &out)
		if err == nil && out != "released" {
			err = fmt.Errorf("out = %q", out)
		}
		got <- err
	}()
	select {
	case <-waiting:
	case <-time.After(waitLimit):
		t.Fatal("wait handler not started")
	}
	// "release" is only handled if "wait" does not block the connection.
	if err := c.Call(callCtx(t), "release", nil, nil); err != nil {
		t.Fatalf("release: %v", err)
	}
	select {
	case err := <-got:
		if err != nil {
			t.Fatalf("wait: %v", err)
		}
	case <-time.After(waitLimit):
		t.Fatal("wait call never finished")
	}
}

func TestBroadcastReachesEveryClient(t *testing.T) {
	s, name := startServer(t, echoHandler)
	clients := []*Client{dialTest(t, name), dialTest(t, name)}
	for _, c := range clients {
		// A completed call proves the server registered the client.
		if err := c.Call(callCtx(t), "nil", nil, nil); err != nil {
			t.Fatal(err)
		}
	}

	s.Broadcast("stats", map[string]int{"n": 1})

	for i, c := range clients {
		select {
		case ev, ok := <-c.Events():
			if !ok {
				t.Fatalf("client %d: events closed", i)
			}
			if ev.Event != "stats" || string(ev.Data) != `{"n":1}` {
				t.Fatalf("client %d: event = %s %s", i, ev.Event, ev.Data)
			}
		case <-time.After(waitLimit):
			t.Fatalf("client %d: no event", i)
		}
	}
}

func TestBroadcastIsNonBlockingForSlowClients(t *testing.T) {
	s, name := startServer(t, echoHandler)

	// A raw client that never reads: its pipe buffer and event queue fill up.
	ctx := callCtx(t)
	raw, err := winio.DialPipeContext(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.Write([]byte(`{"id":1,"cmd":"nil"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	// Wait for the response so the server has registered the raw client.
	if _, err := bufio.NewReader(raw).ReadString('\n'); err != nil {
		t.Fatal(err)
	}

	good := dialTest(t, name)
	if err := good.Call(callCtx(t), "nil", nil, nil); err != nil {
		t.Fatal(err)
	}
	final := make(chan struct{})
	go func() {
		for ev := range good.Events() {
			if ev.Event == "final" {
				close(final)
				return
			}
		}
	}()

	payload := map[string]string{"pad": strings.Repeat("x", 1024)}
	start := time.Now()
	for i := 0; i < 2000; i++ {
		s.Broadcast("stats", payload)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("2000 broadcasts took %v; Broadcast blocks on a slow client", d)
	}
	// The burst may also overflow the reading client's 256-event queue, so
	// a single "final" event can be dropped legitimately; repeat it until the
	// reading client sees one.
	deadline := time.After(waitLimit)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		s.Broadcast("final", nil)
		select {
		case <-final:
			return
		case <-tick.C:
		case <-deadline:
			t.Fatal("a reading client stopped getting events next to a stalled one")
		}
	}
}

func TestBroadcastUnencodableDataIsDropped(t *testing.T) {
	s, name := startServer(t, echoHandler)
	c := dialTest(t, name)
	if err := c.Call(callCtx(t), "nil", nil, nil); err != nil {
		t.Fatal(err)
	}
	s.Broadcast("bad", make(chan int))
	s.Broadcast("good", 1)
	select {
	case ev := <-c.Events():
		if ev.Event != "good" {
			t.Fatalf("first event = %q, want good", ev.Event)
		}
	case <-time.After(waitLimit):
		t.Fatal("no event")
	}
}

func TestUnreadEventsDoNotBlockCalls(t *testing.T) {
	s, name := startServer(t, echoHandler)
	c := dialTest(t, name)
	if err := c.Call(callCtx(t), "nil", nil, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500; i++ {
		s.Broadcast("stats", i)
	}
	var out int
	if err := c.Call(callCtx(t), "echo", 7, &out); err != nil || out != 7 {
		t.Fatalf("Call while events pile up: out=%d err=%v", out, err)
	}
	if n := cap(c.Events()); n != 64 {
		t.Fatalf("events buffer = %d, want 64", n)
	}
}

func TestClientSeesDoneAfterServerClose(t *testing.T) {
	s, name := startServer(t, echoHandler)
	c := dialTest(t, name)
	if err := c.Call(callCtx(t), "nil", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	waitClosed(t, c.Done(), "Done")
	waitClosed(t, c.Events(), "Events")
	err := c.Call(callCtx(t), "nil", nil, nil)
	if !errors.Is(err, ErrClosed) {
		t.Fatalf("Call after server close = %v, want ErrClosed", err)
	}
}

func TestServeReturnsWhenContextCancelled(t *testing.T) {
	name := testPipeName()
	s, err := listen(name, testSDDL, echoHandler, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- s.Serve(ctx) }()

	c := dialTest(t, name)
	if err := c.Call(callCtx(t), "nil", nil, nil); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("Serve = %v, want nil", err)
		}
	case <-time.After(waitLimit):
		t.Fatal("Serve did not return after cancel")
	}
	waitClosed(t, c.Done(), "Done")
}

func TestCloseIsIdempotent(t *testing.T) {
	s, name := startServer(t, echoHandler)
	c := dialTest(t, name)
	if err := c.Close(); err != nil {
		t.Fatalf("first client Close: %v", err)
	}
	_ = c.Close()
	waitClosed(t, c.Done(), "Done")
	if err := c.Call(callCtx(t), "nil", nil, nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("Call after Close = %v, want ErrClosed", err)
	}
	_ = s.Close()
	_ = s.Close()
}

func TestCallHonoursContext(t *testing.T) {
	_, name := startServer(t, func(ctx context.Context, cmd string, args json.RawMessage) (any, error) {
		if cmd == "hang" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return "pong", nil
	})
	c := dialTest(t, name)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := c.Call(ctx, "hang", nil, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Call = %v, want DeadlineExceeded", err)
	}
	var out string
	if err := c.Call(callCtx(t), "ping", nil, &out); err != nil || out != "pong" {
		t.Fatalf("Call after timeout: %q %v", out, err)
	}
}

func TestHandlerContextEndsWhenClientLeaves(t *testing.T) {
	started := make(chan struct{})
	cancelled := make(chan struct{})
	_, name := startServer(t, func(ctx context.Context, cmd string, args json.RawMessage) (any, error) {
		close(started)
		<-ctx.Done()
		close(cancelled)
		return nil, ctx.Err()
	})
	c := dialTest(t, name)
	go func() { _ = c.Call(context.Background(), "hang", nil, nil) }()
	select {
	case <-started:
	case <-time.After(waitLimit):
		t.Fatal("handler not started")
	}
	_ = c.Close()
	select {
	case <-cancelled:
	case <-time.After(waitLimit):
		t.Fatal("handler context not cancelled after the client left")
	}
}

func TestMalformedRequestGetsBadRequest(t *testing.T) {
	_, name := startServer(t, echoHandler)
	raw, err := winio.DialPipeContext(callCtx(t), name)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	r := bufio.NewReader(raw)

	read := func() Response {
		t.Helper()
		_ = raw.SetReadDeadline(time.Now().Add(waitLimit))
		line, err := r.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		var resp Response
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatalf("bad response %q: %v", line, err)
		}
		return resp
	}

	if _, err := raw.Write([]byte("this is not json\n")); err != nil {
		t.Fatal(err)
	}
	if resp := read(); resp.OK || resp.Error == nil || resp.Error.Code != CodeBadRequest {
		t.Fatalf("response = %+v", resp)
	}
	if _, err := raw.Write([]byte(`{"id":5,"args":{}}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if resp := read(); resp.ID != 5 || resp.OK || resp.Error == nil || resp.Error.Code != CodeBadRequest {
		t.Fatalf("missing cmd response = %+v", resp)
	}
	// The connection stays usable.
	if _, err := raw.Write([]byte(`{"id":6,"cmd":"echo","args":[1,2]}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if resp := read(); resp.ID != 6 || !resp.OK || string(resp.Data) != "[1,2]" {
		t.Fatalf("echo response = %+v", resp)
	}
}

// rawLines dials name without the Client and returns a function that sends
// one line and reads the next response line.
func rawLines(t *testing.T, name string) func(line string) string {
	t.Helper()
	raw, err := winio.DialPipeContext(callCtx(t), name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	r := bufio.NewReader(raw)
	return func(line string) string {
		t.Helper()
		if _, err := raw.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
		_ = raw.SetReadDeadline(time.Now().Add(waitLimit))
		got, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		return strings.TrimSuffix(got, "\n")
	}
}

// Spec 9: a successful response looks like {"id":1,"ok":true,"data":{}}.
func TestNilResultIsSentAsEmptyObject(t *testing.T) {
	_, name := startServer(t, echoHandler)
	send := rawLines(t, name)
	if got, want := send(`{"id":1,"cmd":"mode.set","args":{"mode":"max"}}`), `{"id":1,"ok":false,"error":{"code":"unknown_cmd","message":"неизвестная команда mode.set"}}`; got != want {
		t.Fatalf("error response = %s, want %s", got, want)
	}
	if got, want := send(`{"id":2,"cmd":"nil"}`), `{"id":2,"ok":true,"data":{}}`; got != want {
		t.Fatalf("response = %s, want %s", got, want)
	}
}

// Messages produced by the protocol layer reach the GUI, so they are Russian.
func TestProtocolErrorMessagesAreRussian(t *testing.T) {
	_, name := startServer(t, func(ctx context.Context, cmd string, args json.RawMessage) (any, error) {
		switch cmd {
		case "panic":
			panic("boom")
		case "unencodable":
			return make(chan int), nil
		}
		return nil, nil
	})
	send := rawLines(t, name)
	cases := []struct {
		line, code, prefix string
	}{
		{`not json`, CodeBadRequest, "неверный запрос: "},
		{`{"id":3}`, CodeBadRequest, "в запросе нет команды"},
		{`{"id":4,"cmd":"panic"}`, CodeInternal, "внутренняя ошибка: boom"},
		{`{"id":5,"cmd":"unencodable"}`, CodeInternal, "не удалось закодировать ответ: "},
	}
	for _, tc := range cases {
		var resp Response
		line := send(tc.line)
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("%s: bad response %s: %v", tc.line, line, err)
		}
		if resp.OK || resp.Error == nil || resp.Error.Code != tc.code || !strings.HasPrefix(resp.Error.Message, tc.prefix) {
			t.Errorf("%s: response %s, want code %s and message starting %q", tc.line, line, tc.code, tc.prefix)
		}
	}
}

// Serve documents that the server is closed when it returns: no client may
// still be connected at that point.
func TestServeReturnsAfterClientsAreDisconnected(t *testing.T) {
	name := testPipeName()
	s, err := listen(name, testSDDL, echoHandler, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- s.Serve(ctx) }()

	const clients = 8
	for i := 0; i < clients; i++ {
		c := dialTest(t, name)
		if err := c.Call(callCtx(t), "nil", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("Serve = %v", err)
		}
	case <-time.After(waitLimit):
		t.Fatal("Serve did not return after cancel")
	}
	s.mu.Lock()
	left := len(s.conns)
	s.mu.Unlock()
	if left != 0 {
		t.Fatalf("Serve returned with %d clients still connected", left)
	}
}

// flows.list has no size cap (one row per live flow; a torrent client keeps
// thousands), so a response may be far larger than any request.
func TestLargeResponseReachesClient(t *testing.T) {
	big := strings.Repeat("ф", 3<<20) // 6 MiB of UTF-8
	_, name := startServer(t, func(ctx context.Context, cmd string, args json.RawMessage) (any, error) {
		return big, nil
	})
	c := dialTest(t, name)
	var out string
	if err := c.Call(callCtx(t), "flows.list", nil, &out); err != nil {
		t.Fatalf("Call with a large response: %v", err)
	}
	if out != big {
		t.Fatalf("response has %d bytes, want %d", len(out), len(big))
	}
	if err := c.Call(callCtx(t), "flows.list", nil, nil); err != nil {
		t.Fatalf("connection lost after a large response: %v", err)
	}
}

func TestOversizedLineDropsClient(t *testing.T) {
	_, name := startServer(t, echoHandler)
	raw, err := winio.DialPipeContext(callCtx(t), name)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	go func() {
		chunk := []byte(strings.Repeat("a", 64*1024))
		for i := 0; i < (maxLineBytes/len(chunk))+4; i++ {
			if _, err := raw.Write(chunk); err != nil {
				return
			}
		}
	}()
	_ = raw.SetReadDeadline(time.Now().Add(waitLimit))
	buf := make([]byte, 16)
	if _, err := raw.Read(buf); err == nil {
		t.Fatal("expected the server to drop the connection")
	} else if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("server kept a client that sent an oversized line")
	}
}

func TestDialVerifiesServerPID(t *testing.T) {
	_, name := startServer(t, echoHandler)
	self := uint32(os.Getpid())

	var seen uint32
	c, err := dial(callCtx(t), name, func(pid uint32) bool { seen = pid; return pid == self })
	if err != nil {
		t.Fatalf("dial with matching pid: %v", err)
	}
	defer c.Close()
	if seen != self {
		t.Fatalf("verify saw pid %d, want %d", seen, self)
	}
	if err := c.Call(callCtx(t), "nil", nil, nil); err != nil {
		t.Fatal(err)
	}

	c2, err := dial(callCtx(t), name, func(pid uint32) bool { return false })
	if err == nil {
		c2.Close()
		t.Fatal("dial accepted a server that failed verification")
	}
	if !errors.Is(err, ErrUntrustedServer) {
		t.Fatalf("dial error = %v, want ErrUntrustedServer", err)
	}
}

func TestDialWithoutServerFails(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	c, err := dial(ctx, testPipeName(), nil)
	if err == nil {
		c.Close()
		t.Fatal("dial to a missing pipe succeeded")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("dial to a missing pipe took %v", time.Since(start))
	}
}

func TestListenRejectsSecondServer(t *testing.T) {
	_, name := startServer(t, echoHandler)
	s2, err := listen(name, testSDDL, echoHandler, nil)
	if err == nil {
		s2.Close()
		t.Fatal("a second server took over an existing pipe name")
	}
}

func TestListenRequiresHandler(t *testing.T) {
	if s, err := listen(testPipeName(), testSDDL, nil, nil); err == nil {
		s.Close()
		t.Fatal("listen accepted a nil handler")
	}
}

func TestExportedListenAndDial(t *testing.T) {
	oldName, oldSDDL := pipeName, pipeSDDL
	pipeName, pipeSDDL = testPipeName(), testSDDL
	defer func() { pipeName, pipeSDDL = oldName, oldSDDL }()

	s, err := Listen(echoHandler, nil)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Serve(ctx) }()

	c, err := Dial(callCtx(t), nil)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()
	var out []int
	if err := c.Call(callCtx(t), "echo", []int{1, 2, 3}, &out); err != nil || len(out) != 3 {
		t.Fatalf("Call: %v %v", out, err)
	}
}

func TestProductionSDDL(t *testing.T) {
	if pipeName != PipeName || pipeSDDL != PipeSDDL {
		t.Fatal("package defaults must be the production pipe name and SDDL")
	}
	sd, err := windows.SecurityDescriptorFromString(PipeSDDL)
	if err != nil {
		t.Fatalf("PipeSDDL does not parse: %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	iu, err := windows.CreateWellKnownSid(windows.WinInteractiveSid)
	if err != nil {
		t.Fatal(err)
	}
	const fileCreatePipeInstance = 0x4
	found := false
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := aceSID(ace)
		if !sid.Equals(iu) {
			continue
		}
		found = true
		if ace.Mask&fileCreatePipeInstance != 0 {
			t.Fatalf("interactive users may create pipe instances: mask %#x", ace.Mask)
		}
		if ace.Mask&(windows.FILE_READ_DATA|windows.FILE_WRITE_DATA) != windows.FILE_READ_DATA|windows.FILE_WRITE_DATA {
			t.Fatalf("interactive users cannot read and write: mask %#x", ace.Mask)
		}
	}
	if !found {
		t.Fatal("no ACE for interactive users")
	}
}

// aceSID returns the SID stored inline at the end of an ACE.
func aceSID(ace *windows.ACCESS_ALLOWED_ACE) *windows.SID {
	return (*windows.SID)(unsafe.Pointer(&ace.SidStart))
}
