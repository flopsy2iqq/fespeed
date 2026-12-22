package gui

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/ipc"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

type fakeService struct {
	mu         sync.Mutex
	status     ServiceStatus
	conn       serviceConn
	connErr    error
	reconnects int
}

func (s *fakeService) Status() ServiceStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

func (s *fakeService) Conn() (serviceConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connErr != nil {
		return nil, s.connErr
	}
	if s.conn == nil {
		return nil, errNoService
	}
	return s.conn, nil
}

func (s *fakeService) Reconnect() {
	s.mu.Lock()
	s.reconnects++
	s.mu.Unlock()
}

type fakeHost struct {
	mu        sync.Mutex
	elevated  [][]string
	elevErr   error
	elevBlock chan struct{}
	autostart bool
	autoErr   error
	actions   []string
}

func (h *fakeHost) RunElevated(args ...string) error {
	h.mu.Lock()
	h.elevated = append(h.elevated, args)
	block, err := h.elevBlock, h.elevErr
	h.mu.Unlock()
	if block != nil {
		<-block
	}
	return err
}

func (h *fakeHost) Autostart() (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.autostart, h.autoErr
}

func (h *fakeHost) SetAutostart(on bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.autoErr != nil {
		return h.autoErr
	}
	h.autostart = on
	h.actions = append(h.actions, map[bool]string{true: "autostart-on", false: "autostart-off"}[on])
	return nil
}

func (h *fakeHost) OpenWifiSettings() error { h.record("wifi"); return nil }
func (h *fakeHost) HideWindow()             { h.record("hide") }
func (h *fakeHost) MinimiseWindow()         { h.record("minimise") }
func (h *fakeHost) Quit()                   { h.record("quit") }

func (h *fakeHost) record(a string) {
	h.mu.Lock()
	h.actions = append(h.actions, a)
	h.mu.Unlock()
}

func (h *fakeHost) actionList() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.actions...)
}

func (h *fakeHost) elevatedCalls() [][]string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([][]string(nil), h.elevated...)
}

func newTestBridge() (*Bridge, *fakeService, *fakeHost) {
	svc := &fakeService{status: ServiceStatus{State: StateRunning}}
	host := &fakeHost{}
	return newBridge(context.Background(), svc, host, nil), svc, host
}

func invoke(t *testing.T, b *Bridge, cmd string, args string) (json.RawMessage, error) {
	t.Helper()
	var raw json.RawMessage
	if args != "" {
		raw = json.RawMessage(args)
	}
	return b.Invoke(cmd, raw)
}

func TestBridgeOnlyInvokeIsBound(t *testing.T) {
	// Wails binds every exported method of the service type except its
	// lifecycle hooks; the frontend must reach the service only through Invoke.
	typ := reflect.TypeOf(&Bridge{})
	var names []string
	for i := range typ.NumMethod() {
		names = append(names, typ.Method(i).Name)
	}
	if len(names) != 1 || names[0] != "Invoke" {
		t.Fatalf("exported methods of *Bridge: %v, want only Invoke", names)
	}
}

func TestBridgeBindingNameMatchesFrontend(t *testing.T) {
	want := reflect.TypeOf(Bridge{}).PkgPath() + ".Bridge.Invoke"
	if bridgeBindingName != want {
		t.Fatalf("bridgeBindingName %q, Wails computes %q", bridgeBindingName, want)
	}
}

func TestBridgeGuiState(t *testing.T) {
	b, svc, _ := newTestBridge()
	svc.status = ServiceStatus{State: StateMismatch, Detail: "x"}
	out, err := invoke(t, b, "gui.state", "{}")
	if err != nil {
		t.Fatal(err)
	}
	var st ServiceStatus
	if err := json.Unmarshal(out, &st); err != nil || st != svc.status {
		t.Fatalf("gui.state = %s (%v)", out, err)
	}
}

func TestBridgeForwardsToService(t *testing.T) {
	b, svc, _ := newTestBridge()
	conn := newFakeConn(model.ProtoVersion)
	conn.handler = func(cmd string, args any) (any, error) {
		return map[string]any{"cmd": cmd, "args": args}, nil
	}
	svc.conn = conn

	out, err := invoke(t, b, model.CmdModeSet, `{"mode":"max"}`)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Cmd  string         `json:"cmd"`
		Args map[string]any `json:"args"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("result %s: %v", out, err)
	}
	if got.Cmd != model.CmdModeSet || got.Args["mode"] != "max" {
		t.Fatalf("service saw %+v", got)
	}
}

func TestBridgeForwardsWithoutArgs(t *testing.T) {
	b, svc, _ := newTestBridge()
	conn := newFakeConn(model.ProtoVersion)
	conn.handler = func(cmd string, args any) (any, error) { return []int{1, 2}, nil }
	svc.conn = conn
	for _, args := range []string{"", "null"} {
		out, err := invoke(t, b, model.CmdFlowsList, args)
		if err != nil {
			t.Fatal(err)
		}
		if string(out) != "[1,2]" {
			t.Fatalf("result %s", out)
		}
	}
	for _, c := range conn.callList() {
		if c.args != nil {
			t.Fatalf("empty args must be sent as no args, got %#v", c.args)
		}
	}
}

func TestBridgeEmptyServiceResultIsNull(t *testing.T) {
	b, svc, _ := newTestBridge()
	conn := newFakeConn(model.ProtoVersion)
	conn.handler = func(cmd string, args any) (any, error) { return nil, nil }
	svc.conn = conn
	out, err := invoke(t, b, model.CmdPowerSet, `{"on":true}`)
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(out) {
		t.Fatalf("result %q is not JSON", out)
	}
}

func TestBridgeServiceErrorKeepsCodeAndMessage(t *testing.T) {
	b, svc, _ := newTestBridge()
	conn := newFakeConn(model.ProtoVersion)
	conn.handler = func(cmd string, args any) (any, error) {
		return nil, &ipc.Error{Code: ipc.CodeBadArgs, Message: "не больше 4 источников"}
	}
	svc.conn = conn
	_, err := invoke(t, b, model.CmdSourcesSet, `{"sources":[]}`)
	var be *bridgeError
	if !errors.As(err, &be) || be.Code != ipc.CodeBadArgs || be.Message != "не больше 4 источников" {
		t.Fatalf("error %#v", err)
	}
	// The frontend shows err.message as is.
	if err.Error() != "не больше 4 источников" {
		t.Fatalf("Error() = %q", err.Error())
	}
}

func TestBridgeServiceErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
		code string
	}{
		{"closed", ipc.ErrClosed, codeNoService},
		{"timeout", context.DeadlineExceeded, codeTimeout},
		{"other", errors.New("pipe broke"), codeInternal},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, svc, _ := newTestBridge()
			conn := newFakeConn(model.ProtoVersion)
			conn.handler = func(string, any) (any, error) { return nil, c.err }
			svc.conn = conn
			_, err := invoke(t, b, model.CmdAppsList, "")
			if got := bridgeCode(err); got != c.code {
				t.Fatalf("code %q, want %q (%v)", got, c.code, err)
			}
			if err.Error() == "" {
				t.Fatal("empty message")
			}
		})
	}
}

func TestBridgeNoService(t *testing.T) {
	b, svc, _ := newTestBridge()
	svc.conn = nil
	_, err := invoke(t, b, model.CmdStatus, "")
	if bridgeCode(err) != codeNoService {
		t.Fatalf("error %v, want %s", err, codeNoService)
	}
	svc.connErr = errMismatch
	_, err = invoke(t, b, model.CmdPowerSet, `{"on":true}`)
	if bridgeCode(err) != codeMismatch {
		t.Fatalf("error %v, want %s", err, codeMismatch)
	}
}

func TestBridgeElevatedCommands(t *testing.T) {
	cases := []struct {
		cmd, args string
		want      []string
	}{
		{"gui.install", "{}", []string{"install"}},
		{"gui.start", "", []string{"start"}},
		{"gui.metrics", `{"action":"fix"}`, []string{"metrics", "fix"}},
		{"gui.metrics", `{"action":"restore"}`, []string{"metrics", "restore"}},
	}
	for _, c := range cases {
		t.Run(c.cmd+c.args, func(t *testing.T) {
			b, svc, host := newTestBridge()
			if _, err := invoke(t, b, c.cmd, c.args); err != nil {
				t.Fatal(err)
			}
			calls := host.elevatedCalls()
			if len(calls) != 1 || !reflect.DeepEqual(calls[0], c.want) {
				t.Fatalf("elevated %v, want %v", calls, c.want)
			}
			if svc.reconnects != 1 {
				t.Fatalf("reconnects %d, want 1", svc.reconnects)
			}
		})
	}
}

func TestBridgeOutdatedWindowDoesNotInstallItself(t *testing.T) {
	// The service is newer than this window: «fespeed.exe install» from here
	// would put the old version back.
	b, svc, host := newTestBridge()
	svc.status = ServiceStatus{State: StateOutdated}
	_, err := invoke(t, b, "gui.install", "")
	if bridgeCode(err) != codeOutdated || err.Error() == "" {
		t.Fatalf("error %v, want %s", err, codeOutdated)
	}
	if n := len(host.elevatedCalls()); n != 0 {
		t.Fatalf("elevated %d times", n)
	}
}

func TestBridgeMetricsRejectsBadAction(t *testing.T) {
	for _, args := range []string{`{"action":"rm -rf"}`, `{}`, ``, `{"action":1}`} {
		b, _, host := newTestBridge()
		_, err := invoke(t, b, "gui.metrics", args)
		if bridgeCode(err) != codeBadArgs {
			t.Fatalf("args %s: error %v, want %s", args, err, codeBadArgs)
		}
		if n := len(host.elevatedCalls()); n != 0 {
			t.Fatalf("args %s: elevated %d times", args, n)
		}
	}
}

func TestBridgeElevatedErrorPassesThrough(t *testing.T) {
	b, svc, host := newTestBridge()
	host.elevErr = &bridgeError{Code: codeCancelled, Message: "отменено"}
	_, err := invoke(t, b, "gui.install", "")
	if bridgeCode(err) != codeCancelled {
		t.Fatalf("error %v", err)
	}
	if svc.reconnects != 1 {
		t.Fatal("the watcher should re-check the service after a failed action too")
	}
	host.elevErr = errors.New("weird")
	_, err = invoke(t, b, "gui.start", "")
	if bridgeCode(err) != codeFailed || err.Error() == "" {
		t.Fatalf("error %v", err)
	}
}

func TestBridgeOneElevatedActionAtATime(t *testing.T) {
	b, _, host := newTestBridge()
	host.elevBlock = make(chan struct{})
	first := make(chan error, 1)
	go func() {
		_, err := b.Invoke("gui.install", nil)
		first <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for len(host.elevatedCalls()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("first action did not start")
		}
		time.Sleep(time.Millisecond)
	}
	_, err := b.Invoke("gui.start", nil)
	if bridgeCode(err) != codeBusy {
		t.Fatalf("second action: %v, want %s", err, codeBusy)
	}
	close(host.elevBlock)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if n := len(host.elevatedCalls()); n != 1 {
		t.Fatalf("elevated %d times", n)
	}
}

func TestBridgeAutostart(t *testing.T) {
	b, _, host := newTestBridge()
	out, err := invoke(t, b, "gui.autostart.get", "{}")
	if err != nil || string(out) != `{"on":false}` {
		t.Fatalf("get = %s, %v", out, err)
	}
	out, err = invoke(t, b, "gui.autostart.set", `{"on":true}`)
	if err != nil || string(out) != `{"on":true}` {
		t.Fatalf("set = %s, %v", out, err)
	}
	if !host.autostart {
		t.Fatal("autostart not enabled")
	}
	out, err = invoke(t, b, "gui.autostart.get", "")
	if err != nil || string(out) != `{"on":true}` {
		t.Fatalf("get = %s, %v", out, err)
	}
	if _, err := invoke(t, b, "gui.autostart.set", `{}`); bridgeCode(err) != codeBadArgs {
		t.Fatalf("set without on: %v", err)
	}
	host.autoErr = errors.New("registry denied")
	if _, err := invoke(t, b, "gui.autostart.set", `{"on":false}`); bridgeCode(err) != codeFailed {
		t.Fatalf("registry error: %v", err)
	}
}

func TestBridgeWindowCommands(t *testing.T) {
	b, _, host := newTestBridge()
	for _, cmd := range []string{"gui.openWifiSettings", "gui.hide", "gui.minimize", "gui.quit"} {
		if _, err := invoke(t, b, cmd, "{}"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	want := []string{"wifi", "hide", "minimise", "quit"}
	if got := host.actionList(); !reflect.DeepEqual(got, want) {
		t.Fatalf("actions %v, want %v", got, want)
	}
}

func TestBridgeUnknownLocalCommand(t *testing.T) {
	b, svc, host := newTestBridge()
	svc.conn = newFakeConn(model.ProtoVersion)
	_, err := invoke(t, b, "gui.format", "{}")
	if bridgeCode(err) != codeUnknownCmd {
		t.Fatalf("error %v", err)
	}
	if !strings.Contains(err.Error(), "gui.format") {
		t.Fatalf("message %q should name the command", err.Error())
	}
	if len(svc.conn.(*fakeConn).callList()) != 0 || len(host.actionList()) != 0 {
		t.Fatal("an unknown gui.* command must not reach the service or the host")
	}
}

func TestBridgeErrorMarshalsCodeAndMessage(t *testing.T) {
	// Wails sends json.Marshal(&err) as the error cause.
	var err error = &bridgeError{Code: codeBusy, Message: "подождите"}
	b, jerr := json.Marshal(&err)
	if jerr != nil || string(b) != `{"code":"busy","message":"подождите"}` {
		t.Fatalf("cause %s (%v)", b, jerr)
	}
}
