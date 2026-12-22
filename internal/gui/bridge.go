package gui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/ipc"
)

// bridgeBindingName is the name the frontend calls Bridge.Invoke by
// (Call.ByName). Wails builds it as "<package path>.<type>.<method>"; app.js
// holds the same string in its BRIDGE constant.
const bridgeBindingName = "github.com/flopsy2iqq/fespeed/internal/gui.Bridge.Invoke"

// Events emitted to the window.
const (
	eventService = "fespeed:service" // ServiceStatus
	eventStats   = "fespeed:stats"   // model.Snapshot JSON, as sent by the service
	eventToast   = "fespeed:toast"   // short Russian text
)

// callTimeout bounds one command forwarded to the service. Some commands
// probe the network or scan Wi-Fi, so it is generous.
const callTimeout = 30 * time.Second

// Error codes of the bridge. Errors of the service keep their own codes.
const (
	codeNoService  = "no_service"
	codeMismatch   = "mismatch"
	codeOutdated   = "outdated"
	codeTimeout    = "timeout"
	codeInternal   = "internal"
	codeBadArgs    = "bad_args"
	codeUnknownCmd = "unknown_cmd"
	codeBusy       = "busy"
	codeCancelled  = "cancelled"
	codeFailed     = "failed"
)

// bridgeError is the error the frontend receives. Wails puts Error() into
// the rejected promise's message, which the window shows as is, and the
// JSON encoding (code and message) into its cause.
type bridgeError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *bridgeError) Error() string { return e.Message }

var (
	errNoService = &bridgeError{codeNoService, "Нет связи со службой fespeed."}
	errMismatch  = &bridgeError{codeMismatch, "Служба fespeed устарела: обновите её."}
	errOutdated  = &bridgeError{codeOutdated, "Служба fespeed новее этого окна: закройте его и откройте fespeed снова."}
	errTimeout   = &bridgeError{codeTimeout, "Служба fespeed не ответила вовремя."}
	errBusy      = &bridgeError{codeBusy, "Подождите: предыдущее действие ещё выполняется."}
)

// bridgeCode returns the code of a *bridgeError, "" otherwise.
func bridgeCode(err error) string {
	var be *bridgeError
	if errors.As(err, &be) {
		return be.Code
	}
	return ""
}

// service is what the bridge needs from the watcher.
type service interface {
	Status() ServiceStatus
	Conn() (serviceConn, error)
	Reconnect()
}

// host is what the bridge needs from the window and the OS. Errors it
// returns are shown to the user; RunElevated returns *bridgeError values.
type host interface {
	RunElevated(args ...string) error
	Autostart() (bool, error)
	SetAutostart(on bool) error
	OpenWifiSettings() error
	HideWindow()
	MinimiseWindow()
	Quit()
}

// Bridge is the only service bound to the frontend. Its single exported
// method, Invoke, carries every command of app.js: commands starting with
// "gui." are handled here, every other command goes to the fespeed service
// over the pipe unchanged.
type Bridge struct {
	ctx  context.Context
	svc  service
	host host
	log  *slog.Logger

	elevated sync.Mutex // one UAC action at a time
}

func newBridge(ctx context.Context, svc service, h host, log *slog.Logger) *Bridge {
	if log == nil {
		log = slog.Default()
	}
	return &Bridge{ctx: ctx, svc: svc, host: h, log: log}
}

// Invoke runs one command for the frontend and returns its JSON result.
func (b *Bridge) Invoke(cmd string, args json.RawMessage) (json.RawMessage, error) {
	if strings.HasPrefix(cmd, "gui.") {
		res, err := b.local(cmd, args)
		if err != nil {
			b.log.Info("gui: command failed", "cmd", cmd, "err", err)
			return nil, err
		}
		return encode(res)
	}
	return b.forward(cmd, args)
}

// forward sends cmd to the service and returns the raw result.
func (b *Bridge) forward(cmd string, args json.RawMessage) (json.RawMessage, error) {
	conn, err := b.svc.Conn()
	if err != nil {
		return nil, err
	}
	var a any
	if t := bytes.TrimSpace(args); len(t) > 0 && !bytes.Equal(t, []byte("null")) {
		a = json.RawMessage(t)
	}
	ctx, cancel := context.WithTimeout(b.ctx, callTimeout)
	defer cancel()
	var out json.RawMessage
	if err := conn.Call(ctx, cmd, a, &out); err != nil {
		b.log.Info("gui: service command failed", "cmd", cmd, "err", err)
		return nil, serviceError(err)
	}
	if len(out) == 0 {
		out = json.RawMessage("null")
	}
	return out, nil
}

// serviceError turns an error of ipc.Client.Call into a *bridgeError.
func serviceError(err error) error {
	var ie *ipc.Error
	switch {
	case errors.As(err, &ie):
		msg := ie.Message
		if msg == "" {
			msg = "Служба fespeed отклонила команду (" + ie.Code + ")."
		}
		return &bridgeError{Code: ie.Code, Message: msg}
	case errors.Is(err, ipc.ErrClosed):
		return errNoService
	case errors.Is(err, context.DeadlineExceeded):
		return errTimeout
	case errors.Is(err, context.Canceled):
		return &bridgeError{codeNoService, "Окно fespeed закрывается."}
	}
	return &bridgeError{codeInternal, "Ошибка связи со службой fespeed: " + err.Error()}
}

// empty is the result of commands that return nothing.
var empty = struct{}{}

type onArgs struct {
	On *bool `json:"on"`
}

func (b *Bridge) local(cmd string, args json.RawMessage) (any, error) {
	switch cmd {
	case "gui.state":
		return b.svc.Status(), nil
	case "gui.install":
		if b.svc.Status().State == StateOutdated {
			// The service is newer: «fespeed.exe install» of this build
			// would put the old version back.
			return nil, errOutdated
		}
		return empty, b.elevate("install")
	case "gui.start":
		return empty, b.elevate("start")
	case "gui.metrics":
		var a struct {
			Action string `json:"action"`
		}
		if err := decodeArgs(args, &a); err != nil || (a.Action != "fix" && a.Action != "restore") {
			return nil, &bridgeError{codeBadArgs, "Неизвестное действие с метриками."}
		}
		return empty, b.elevate("metrics", a.Action)
	case "gui.autostart.get":
		on, err := b.host.Autostart()
		if err != nil {
			return nil, &bridgeError{codeFailed, "Не удалось прочитать автозапуск: " + err.Error()}
		}
		return map[string]bool{"on": on}, nil
	case "gui.autostart.set":
		var a onArgs
		if err := decodeArgs(args, &a); err != nil || a.On == nil {
			return nil, &bridgeError{codeBadArgs, "Не указано, включить ли автозапуск."}
		}
		if err := b.host.SetAutostart(*a.On); err != nil {
			return nil, &bridgeError{codeFailed, "Не удалось изменить автозапуск: " + err.Error()}
		}
		return map[string]bool{"on": *a.On}, nil
	case "gui.openWifiSettings":
		if err := b.host.OpenWifiSettings(); err != nil {
			return nil, &bridgeError{codeFailed, "Не удалось открыть настройки Wi-Fi: " + err.Error()}
		}
		return empty, nil
	case "gui.hide":
		b.host.HideWindow()
		return empty, nil
	case "gui.minimize":
		b.host.MinimiseWindow()
		return empty, nil
	case "gui.quit":
		b.host.Quit()
		return empty, nil
	}
	return nil, &bridgeError{codeUnknownCmd, "Неизвестная команда " + cmd + "."}
}

// elevate runs fespeed.exe with args through UAC and then makes the watcher
// look at the service again, whatever the outcome.
func (b *Bridge) elevate(args ...string) error {
	if !b.elevated.TryLock() {
		return errBusy
	}
	defer b.elevated.Unlock()
	b.log.Info("gui: elevated action", "args", args)
	err := b.host.RunElevated(args...)
	b.svc.Reconnect()
	if err != nil && bridgeCode(err) == "" {
		err = &bridgeError{codeFailed, "Действие не выполнено: " + err.Error()}
	}
	return err
}

// decodeArgs decodes the arguments of a local command; missing arguments
// decode as an empty object.
func decodeArgs(args json.RawMessage, v any) error {
	t := bytes.TrimSpace(args)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		t = []byte("{}")
	}
	return json.Unmarshal(t, v)
}

func encode(v any) (json.RawMessage, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, &bridgeError{codeInternal, "Ошибка кодирования ответа: " + err.Error()}
	}
	return b, nil
}
